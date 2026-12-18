/*
 * DreamAV 原生接口头文件（Cdecl）
 * ---------------------------------------------------------------------------
 * 由 DreamAV.Native 项目通过 NativeAOT 导出为 dreamav.dll。
 *
 * 所有字符串均为 UTF-8、以 NUL 结尾。
 * 返回值约定：
 *    >= 0   状态码：0 成功 / 10 安全 / 11 可疑 / 12 恶意 / 13 无法判定
 *    < 0    错误：
 *            -1 未初始化    -2 参数错误    -3 内部错误
 *            -(1000 + n)  缓冲区不足，n 为所需字节数（含结尾 NUL）
 *
 * 典型用法：
 *   dreamav_init("E:\\le\\0Safe\\my2dream");
 *   char buf[8192];
 *   int rc = dreamav_scan("C:\\sample.exe", buf, sizeof(buf));
 *   if (rc == -(1000 + 12345)) { ...按需扩容... }
 *   printf("%d %s\n", rc, buf);
 */

#ifndef DREAMAV_H
#define DREAMAV_H

#ifdef __cplusplus
extern "C" {
#endif

/* 库版本（静态字符串，无需释放） */
__declspec(dllimport) const char* __stdcall dreamav_version(void);

/* 初始化引擎；projectRoot 为包含 data/models 的目录 */
__declspec(dllimport) int __stdcall dreamav_init(const char* projectRoot);

/* 扫描文件，JSON 结果写入 buffer；返回判定状态码 */
__declspec(dllimport) int __stdcall dreamav_scan(const char* path, char* buffer, int capacity);

/* 只取分数与判定字符串 */
__declspec(dllimport) int __stdcall dreamav_score(const char* path, double* score,
                                                  char* verdictBuffer, int verdictCapacity);

/* 取最近一次错误信息 */
__declspec(dllimport) int __stdcall dreamav_last_error(char* buffer, int capacity);

#ifdef __cplusplus
}
#endif

#endif /* DREAMAV_H */
