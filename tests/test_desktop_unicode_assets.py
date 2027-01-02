"""Use only local model weights, numeric fixtures, and inert in-memory test rules."""
from pathlib import Path
from shutil import copyfile

import numpy as np
import pytest

from dreamav.models.tree import TreeModel
from dreamav.rules.yara_engine import YaraEngine


def test_non_ascii_tree_matches_reference(tmp_path):
    model_dir = Path(__file__).resolve().parents[1] / 'data/models'
    source = model_dir / 'leakfree_v1_tree.txt'
    if not source.is_file():
        pytest.skip('requires the release tree asset')
    dest = tmp_path / '用户 下载' / '主模型.txt'
    dest.parent.mkdir()
    copyfile(source, dest)
    copyfile(source.with_suffix('.meta.json'), dest.with_suffix('.meta.json'))
    english = TreeModel.load(source, source.with_suffix('.meta.json'))
    chinese = TreeModel.load(dest, dest.with_suffix('.meta.json'))
    assert chinese.booster.num_trees() == english.booster.num_trees() > 0
    x = np.random.default_rng(123).normal(size=(4, english.meta.dim)).astype('float32')
    np.testing.assert_array_equal(english.predict_proba(x, 1), chinese.predict_proba(x, 1))


def test_unicode_rule_cache_roundtrip(tmp_path):
    rules = tmp_path / '规则 测试'
    rules.mkdir()
    (rules / 'all.yar').write_text('rule Nothing {condition: false}', encoding='utf-8')
    (rules / 'mz.yar').write_text('rule NoMatch {condition: uint16(0) == 0x5A4D and false}', encoding='utf-8')
    for expected in ['miss', 'hit']:
        engine = YaraEngine([rules], cache_dir=tmp_path / '中文 缓存')
        assert engine.load() == 2 and engine.cache_status == expected
        assert engine.rules is not None and engine.rules_non_mz is not None
        assert not engine.load_errors
