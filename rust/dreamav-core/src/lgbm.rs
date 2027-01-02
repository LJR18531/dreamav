//! Minimal LightGBM text-model inference engine.
//!
//! Production scan workers otherwise import the Python LightGBM package, which
//! pulls in scikit-learn, SciPy and pandas (~6s startup and ~150MB resident per
//! worker) just to evaluate a few hundred numeric trees.  This module parses the
//! common LightGBM v3/v4 text format for numerical, non-linear trees and
//! evaluates them directly in Rust.  Unsupported models return an explicit error
//! so the Python caller can fall back to `lightgbm.Booster` unchanged.
//!
//! Supported: `binary` (with sigmoid parameter) and regression objectives,
//! `num_class=1`, `num_tree_per_iteration=1`, `num_cat=0`, `is_linear=0`,
//! `decision_type` values 0 or 2 (default-right / default-left numerical).
//! Everything else (categorical splits, linear trees, multiclass, ranking, ...)
//! is rejected rather than approximated.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Clone, Copy)]
enum OutputTransform {
    Raw,
    Sigmoid(f64),
}

#[derive(Debug)]
struct Split {
    feature: u32,
    threshold: f64,
    default_left: bool,
    left: i32,
    right: i32,
}

#[derive(Debug)]
struct Tree {
    splits: Vec<Split>,
    leaves: Vec<f64>,
}

#[derive(Debug)]
pub struct Model {
    num_features: usize,
    trees: Vec<Tree>,
    output: OutputTransform,
}

impl Model {
    pub fn num_features(&self) -> usize {
        self.num_features
    }

    pub fn num_trees(&self) -> usize {
        self.trees.len()
    }

    pub fn predict_row(&self, features: &[f32]) -> Result<f64, String> {
        if features.len() != self.num_features {
            return Err(format!(
                "feature dimension mismatch: expected {}, got {}",
                self.num_features,
                features.len()
            ));
        }
        let mut raw = 0.0_f64;
        for tree in &self.trees {
            if tree.splits.is_empty() {
                // LightGBM v4 stores learning-rate shrinkage already applied
                // to leaf values; the `shrinkage=` line is informational only.
                raw += tree.leaves.first().copied().unwrap_or(0.0);
                continue;
            }
            let mut node = 0usize;
            let mut steps = 0usize;
            let output = loop {
                if node >= tree.splits.len() {
                    return Err("invalid tree node index".to_string());
                }
                steps += 1;
                if steps > tree.splits.len() + 1 {
                    return Err("tree cycle detected".to_string());
                }
                let split = &tree.splits[node];
                if split.feature as usize >= features.len() {
                    return Err("split feature out of bounds".to_string());
                }
                let value = features[split.feature as usize] as f64;
                let go_left = if value.is_nan() {
                    split.default_left
                } else {
                    value <= split.threshold
                };
                let child = if go_left { split.left } else { split.right };
                if child < 0 {
                    let leaf_idx = (-child - 1) as usize;
                    let leaf = *tree
                        .leaves
                        .get(leaf_idx)
                        .ok_or_else(|| "leaf index out of bounds".to_string())?;
                    break leaf;
                }
                node = child as usize;
            };
            raw += output;
        }
        let probability = match self.output {
            OutputTransform::Raw => raw,
            OutputTransform::Sigmoid(scale) => {
                let z = raw * scale;
                if z >= 0.0 {
                    1.0 / (1.0 + (-z).exp())
                } else {
                    let e = z.exp();
                    e / (1.0 + e)
                }
            }
        };
        Ok(probability)
    }
}

fn parse_ints<T: std::str::FromStr>(text: &str, label: &str) -> Result<Vec<T>, String> {
    text.split_whitespace()
        .map(|part| {
            part.parse::<T>()
                .map_err(|_| format!("invalid integer in {label}: {part}"))
        })
        .collect()
}

fn parse_floats(text: &str, label: &str) -> Result<Vec<f64>, String> {
    text.split_whitespace()
        .map(|part| {
            part.parse::<f64>()
                .map_err(|_| format!("invalid float in {label}: {part}"))
        })
        .collect()
}

fn parse_objective(text: &str) -> Result<OutputTransform, String> {
    let mut parts = text.split_whitespace();
    let name = parts.next().unwrap_or("");
    match name {
        "binary" => {
            let mut scale = 1.0_f64;
            for token in parts {
                if let Some(rest) = token.strip_prefix("sigmoid:") {
                    scale = rest
                        .parse::<f64>()
                        .map_err(|_| format!("invalid sigmoid parameter: {token}"))?;
                }
            }
            if !scale.is_finite() || scale == 0.0 {
                return Err("invalid sigmoid parameter".to_string());
            }
            Ok(OutputTransform::Sigmoid(scale))
        }
        "regression"
        | "regression_l1"
        | "l1"
        | "l2"
        | "huber"
        | "fair"
        | "quantile"
        | "mape"
        | "gamma"
        | "tweedie"
        | "poisson" => Ok(OutputTransform::Raw),
        other => Err(format!("unsupported objective: {other}")),
    }
}

#[derive(Default)]
struct TreeFields {
    num_leaves: Option<usize>,
    num_cat: Option<usize>,
    is_linear: Option<usize>,
    shrinkage: Option<f64>,
    split_feature: Vec<u32>,
    threshold: Vec<f64>,
    decision_type: Vec<u32>,
    left_child: Vec<i32>,
    right_child: Vec<i32>,
    leaf_value: Vec<f64>,
}

impl TreeFields {
    fn finish(self) -> Result<Tree, String> {
        if self.num_cat.unwrap_or(0) != 0 {
            return Err("categorical trees are not supported".to_string());
        }
        if self.is_linear.unwrap_or(0) != 0 {
            return Err("linear trees are not supported".to_string());
        }
        let num_leaves = self.num_leaves.ok_or_else(|| "missing num_leaves".to_string())?;
        if num_leaves == 0 {
            return Err("num_leaves must be positive".to_string());
        }
        if self.leaf_value.len() != num_leaves {
            return Err(format!(
                "leaf_value count {} != num_leaves {}",
                self.leaf_value.len(),
                num_leaves
            ));
        }
        let internal = num_leaves - 1;
        if self.split_feature.len() != internal
            || self.threshold.len() != internal
            || self.decision_type.len() != internal
            || self.left_child.len() != internal
            || self.right_child.len() != internal
        {
            return Err("tree split arrays length mismatch".to_string());
        }
        let mut splits = Vec::with_capacity(internal);
        for i in 0..internal {
            let dt = self.decision_type[i];
            // bit0 = categorical, bit1 = default_left, bits2+ = missing_type.
            // Production models use 0 (default right) or 2 (default left).
            if dt & !0b10 != 0 {
                return Err(format!("unsupported decision_type {dt}"));
            }
            let threshold = self.threshold[i];
            if threshold.is_nan() {
                return Err("NaN threshold".to_string());
            }
            let check_child = |child: i32| -> Result<(), String> {
                if child < 0 {
                    let leaf = (-child - 1) as usize;
                    if leaf >= num_leaves {
                        return Err("leaf child out of bounds".to_string());
                    }
                } else {
                    let node = child as usize;
                    if node >= internal || node == i {
                        return Err("internal child out of bounds".to_string());
                    }
                }
                Ok(())
            };
            check_child(self.left_child[i])?;
            check_child(self.right_child[i])?;
            splits.push(Split {
                feature: self.split_feature[i],
                threshold,
                default_left: (dt & 0b10) != 0,
                left: self.left_child[i],
                right: self.right_child[i],
            });
        }
        let shrinkage = self.shrinkage.unwrap_or(1.0);
        if !shrinkage.is_finite() {
            return Err("invalid shrinkage".to_string());
        }
        Ok(Tree {
            splits,
            leaves: self.leaf_value,
        })
    }
}

pub fn parse_model(text: &str) -> Result<Model, String> {
    let mut lines = text.lines().map(|line| line.trim_end_matches('\r'));
    let mut version: Option<String> = None;
    let mut num_class: usize = 1;
    let mut num_tree_per_iteration: usize = 1;
    let mut max_feature_idx: Option<usize> = None;
    let mut objective: Option<String> = None;

    // Header ends at the first empty line.
    for line in &mut lines {
        if line.trim().is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once('=') {
            match key {
                "version" => version = Some(value.to_string()),
                "num_class" => {
                    num_class = value
                        .trim()
                        .parse()
                        .map_err(|_| "invalid num_class".to_string())?
                }
                "num_tree_per_iteration" => {
                    num_tree_per_iteration = value
                        .trim()
                        .parse()
                        .map_err(|_| "invalid num_tree_per_iteration".to_string())?
                }
                "max_feature_idx" => {
                    max_feature_idx = Some(
                        value
                            .trim()
                            .parse()
                            .map_err(|_| "invalid max_feature_idx".to_string())?,
                    )
                }
                "objective" => objective = Some(value.trim().to_string()),
                _ => {}
            }
        }
    }
    let version = version.unwrap_or_default();
    if version != "v4" && version != "v3" {
        return Err(format!("unsupported LightGBM model version: {version}"));
    }
    if num_class != 1 || num_tree_per_iteration != 1 {
        return Err("multiclass models are not supported".to_string());
    }
    let output = parse_objective(
        objective
            .as_deref()
            .ok_or_else(|| "missing objective in model header".to_string())?,
    )?;
    let num_features = max_feature_idx
        .ok_or_else(|| "missing max_feature_idx".to_string())?
        .checked_add(1)
        .ok_or_else(|| "invalid max_feature_idx".to_string())?;

    let mut trees: Vec<Tree> = Vec::new();
    let mut current: Option<TreeFields> = None;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(fields) = current.take() {
                trees.push(fields.finish()?);
            }
            continue;
        }
        if trimmed.starts_with("Tree=") {
            if let Some(fields) = current.take() {
                trees.push(fields.finish()?);
            }
            current = Some(TreeFields::default());
            continue;
        }
        let Some(fields) = current.as_mut() else {
            // Extra blocks after the trees (feature importances etc.).
            continue;
        };
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        match key {
            "num_leaves" => {
                fields.num_leaves = Some(
                    value
                        .trim()
                        .parse()
                        .map_err(|_| "invalid num_leaves".to_string())?,
                )
            }
            "num_cat" => {
                fields.num_cat = Some(
                    value
                        .trim()
                        .parse()
                        .map_err(|_| "invalid num_cat".to_string())?,
                )
            }
            "is_linear" => {
                fields.is_linear = Some(
                    value
                        .trim()
                        .parse()
                        .map_err(|_| "invalid is_linear".to_string())?,
                )
            }
            "shrinkage" => {
                fields.shrinkage = Some(
                    value
                        .trim()
                        .parse()
                        .map_err(|_| "invalid shrinkage".to_string())?,
                )
            }
            "split_feature" => fields.split_feature = parse_ints(value, key)?,
            "threshold" => fields.threshold = parse_floats(value, key)?,
            "decision_type" => fields.decision_type = parse_ints(value, key)?,
            "left_child" => fields.left_child = parse_ints(value, key)?,
            "right_child" => fields.right_child = parse_ints(value, key)?,
            "leaf_value" => fields.leaf_value = parse_floats(value, key)?,
            _ => {}
        }
    }
    if let Some(fields) = current.take() {
        trees.push(fields.finish()?);
    }
    if trees.is_empty() {
        return Err("no trees found in model".to_string());
    }
    for tree in &trees {
        for split in &tree.splits {
            if split.feature as usize >= num_features {
                return Err("split feature exceeds max_feature_idx".to_string());
            }
        }
    }
    Ok(Model {
        num_features,
        trees,
        output,
    })
}

pub fn load_file(path: &Path) -> Result<Arc<Model>, String> {
    let text = fs::read_to_string(path)
        .map_err(|exc| format!("read LightGBM model {}: {exc}", path.display()))?;
    parse_model(&text).map(Arc::new)
}

fn handles() -> &'static Mutex<HashMap<u64, Arc<Model>>> {
    static HANDLES: OnceLock<Mutex<HashMap<u64, Arc<Model>>>> = OnceLock::new();
    HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn last_error_slot() -> &'static Mutex<String> {
    static LAST_ERROR: OnceLock<Mutex<String>> = OnceLock::new();
    LAST_ERROR.get_or_init(|| Mutex::new(String::new()))
}

fn set_last_error(message: impl Into<String>) {
    if let Ok(mut slot) = last_error_slot().lock() {
        *slot = message.into();
    }
}

pub fn last_error() -> String {
    last_error_slot()
        .lock()
        .map(|slot| slot.clone())
        .unwrap_or_default()
}

pub fn register_model(model: Model) -> u64 {
    register_model_arc(Arc::new(model))
}

pub fn model_count() -> usize {
    handles().lock().map(|map| map.len()).unwrap_or(0)
}

pub fn get_model(handle: u64) -> Option<Arc<Model>> {
    handles().lock().ok().and_then(|map| map.get(&handle).cloned())
}

pub fn release_model(handle: u64) {
    if let Ok(mut map) = handles().lock() {
        map.remove(&handle);
    }
}

/// Load a LightGBM text model from a UTF-8 path.  Returns 0 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_lgbm_load_file(path: *const u8, path_len: usize) -> u64 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<u64, String> {
        if path.is_null() || path_len == 0 {
            return Err("empty model path".to_string());
        }
        let bytes = unsafe { slice::from_raw_parts(path, path_len) };
        let text = std::str::from_utf8(bytes).map_err(|_| "model path is not UTF-8".to_string())?;
        let model = load_file(Path::new(text))?;
        Ok(register_model_arc(model))
    }));
    match result {
        Ok(Ok(handle)) => {
            set_last_error("");
            handle
        }
        Ok(Err(message)) => {
            set_last_error(message);
            0
        }
        Err(_) => {
            set_last_error("LightGBM loader panicked");
            0
        }
    }
}

pub fn register_model_arc(model: Arc<Model>) -> u64 {
    static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut map) = handles().lock() {
        map.insert(handle, model);
        handle
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_lgbm_free(handle: u64) {
    release_model(handle);
}

/// Query model metadata.  Returns 0 on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_lgbm_info(
    handle: u64,
    out_num_features: *mut u32,
    out_num_trees: *mut u32,
) -> i32 {
    let Some(model) = get_model(handle) else {
        return -1;
    };
    if !out_num_features.is_null() {
        unsafe { *out_num_features = model.num_features() as u32 };
    }
    if !out_num_trees.is_null() {
        unsafe { *out_num_trees = model.num_trees() as u32 };
    }
    0
}

/// Predict probabilities for `n_rows` contiguous float32 feature rows.
/// Returns 0 on success, negative on invalid input/handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_lgbm_predict(
    handle: u64,
    features: *const f32,
    n_rows: usize,
    n_features: usize,
    out: *mut f64,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), i32> {
        if n_rows == 0 {
            return Ok(());
        }
        if features.is_null() || out.is_null() {
            return Err(-1);
        }
        let model = get_model(handle).ok_or(-1)?;
        if n_features != model.num_features() {
            return Err(-2);
        }
        let total = n_rows.checked_mul(n_features).ok_or(-3)?;
        let input = unsafe { slice::from_raw_parts(features, total) };
        let output = unsafe { slice::from_raw_parts_mut(out, n_rows) };
        for (idx, row) in input.chunks_exact(n_features).enumerate() {
            output[idx] = model.predict_row(row).map_err(|_| -3)?;
        }
        Ok(())
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(code)) => code,
        Err(_) => -99,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
tree
version=v4
num_class=1
num_tree_per_iteration=1
max_feature_idx=1
objective=binary sigmoid:1

Tree=0
num_leaves=2
num_cat=0
shrinkage=1
split_feature=0
threshold=1.5
decision_type=2
left_child=-1
right_child=-2
leaf_value=-1 1
is_linear=0

Tree=1
num_leaves=2
num_cat=0
shrinkage=0.1
split_feature=1
threshold=-2
decision_type=2
left_child=-1
right_child=-2
leaf_value=0.25 -0.5
is_linear=0
";

    fn sigmoid(value: f64) -> f64 {
        1.0 / (1.0 + (-value).exp())
    }

    #[test]
    fn predicts_numeric_trees_without_shrinking_leaf_twice() {
        let model = parse_model(SAMPLE).expect("sample model should parse");
        assert_eq!(model.num_features(), 2);
        assert_eq!(model.num_trees(), 2);
        // Tree0: 1.0 <= 1.5 -> leaf -1. Tree1: 0 > -2 -> leaf -0.5.
        let probability = model.predict_row(&[1.0_f32, 0.0_f32]).unwrap();
        assert!((probability - sigmoid(-1.5)).abs() < 1e-12);
        // Tree0: 2.0 > 1.5 -> leaf 1. Tree1: -3 <= -2 -> leaf 0.25.
        let probability = model.predict_row(&[2.0_f32, -3.0_f32]).unwrap();
        assert!((probability - sigmoid(1.25)).abs() < 1e-12);
    }

    #[test]
    fn nan_takes_default_left_branch() {
        let model = parse_model(SAMPLE).expect("sample model should parse");
        let probability = model.predict_row(&[f32::NAN, 0.0_f32]).unwrap();
        // NaN -> default_left -> leaf -1; tree1 0 > -2 -> -0.5.
        assert!((probability - sigmoid(-1.5)).abs() < 1e-12);
    }

    #[test]
    fn rejects_unsupported_categorical_and_multiclass_models() {
        let categorical = SAMPLE.replacen("num_cat=0", "num_cat=1", 1);
        assert!(parse_model(&categorical).is_err());
        let multiclass = SAMPLE.replacen("num_class=1", "num_class=3", 1);
        assert!(parse_model(&multiclass).is_err());
        let linear = SAMPLE.replacen("is_linear=0", "is_linear=1", 1);
        assert!(parse_model(&linear).is_err());
    }

    #[test]
    fn ffi_loads_info_predicts_and_frees() {
        let path = std::env::temp_dir().join(format!(
            "dreamav_lgbm_ffi_test_{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, SAMPLE).expect("write temp model");
        let path_text = path.to_string_lossy().into_owned();
        let path_bytes = path_text.as_bytes();
        let handle = unsafe { dreamav_lgbm_load_file(path_bytes.as_ptr(), path_bytes.len()) };
        let _ = std::fs::remove_file(&path);
        assert_ne!(handle, 0);
        let mut features = 0_u32;
        let mut trees = 0_u32;
        let code = unsafe { dreamav_lgbm_info(handle, &mut features, &mut trees) };
        assert_eq!(code, 0);
        assert_eq!((features, trees), (2, 2));
        let input = [1.0_f32, 0.0_f32];
        let mut out = [0.0_f64; 1];
        let code = unsafe {
            dreamav_lgbm_predict(handle, input.as_ptr(), 1, 2, out.as_mut_ptr())
        };
        assert_eq!(code, 0);
        assert!((out[0] - sigmoid(-1.5)).abs() < 1e-12);
        unsafe { dreamav_lgbm_free(handle) };
        assert!(get_model(handle).is_none());
    }
}
