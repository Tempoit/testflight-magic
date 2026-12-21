# sap.wasm 恢复说明

本目录缺 `sap.wasm`（53,890,585 字节），因超过 GitHub 网页上传（25 MB）与 Contents API 的实际限制未入库。它是上游原包的未修改资源，恢复方法：

1. 下载原包：https://raw.githubusercontent.com/ScriptingApp/Community-Scripts/refs/heads/main/TestFlight魔法攻击.scripting
2. 该文件是 zip，解包后取 `assets/store-login/sap.wasm` 放回本目录。
3. 校验 SHA-256 应为：
   `d5cedb84045079836df67f4708572068a4bd79ddc9b6fff46173d169ad8d43c9`

如需完整入库，在电脑上 `git clone` 本仓库后把该文件拷入对应路径再 `git push`（小于 100 MB 可推，50 MB 以上有警告）。
