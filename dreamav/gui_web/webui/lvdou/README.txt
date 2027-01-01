绿豆 TTS（lvdou-tts）本地静态资源
=====================================

本目录中的运行时资源下载自公开上游：
  项目主页：https://github.com/di404/lvdou-tts
  资源地址：https://di404.github.io/lvdou-tts/

文件清单（未修改）：
  lvdou.wasm        16,114 字节  SHA-256 3DA94D0723A08AEB4FA9CB026F9C6D62A7B48EF4D90D1ACA4026A8AE74461C09
  g2p.wasm          13,067 字节  SHA-256 BC6378F6FFCF4235557E7277F86EC79E8EAE0169C06F4D73864E826B57C2C62A
  models/lvdou.lvd  89,163 字节  SHA-256 B7D9B5D5DAD1D80B877DC22A794DA64B4A0D1B809B554A6D5DFD866049E1A018
  models/g2p.zg2u   10,318 字节  SHA-256 59E8220039D0D700EECD64B282F7C0DD949EFDB1FF514EE8667D17DFCC5A1CBB

说明：
- DreamAV 内置 AI 语音朗读为可选功能（默认关闭）。启用后由浏览器仅从本机
  DreamAV 本地服务按需加载上述资源，在 WebAssembly 中离线合成，不发送对话内容。
- 如上游仓库的授权条款不适用于你的分发场景，可在 AI 设置中清空资源地址
  并改为自建静态服务器地址，或删除本目录后改用远程地址。
