# 五引擎本机复核与部署

当前ClamAV是本轮私有回环组件，文件位于D:/AgeisAV_NextStage_20261130/runtime/clamav-1.5.5，绝未复制VM库或安装系统服务。已核验Cisco Talos官方分离签名：指纹5BADCA2665EF59DCF8A23D8B707F0DB480836771；ZIP SHA256=90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4。FreshClam退出0，库28197；无害EICAR内存流匹配、普通内存流不匹配。本机控制器1小时预算，退出后不可用属真实状态。

新机器可从https://www.clamav.net/downloads取得对应官方1.5.5 ZIP，核对上述摘要后使用新增experiments/windows_clamav_sidecar_next.py prepare/update/run，在仓库外新目录显式配置，不覆盖原1.5.4脚本。先查端口3310，已有监听时不接管/不停止他人服务。新helper的prepare已在另一目录实际运行，50文件/134500768字节。

LightGBM仍需原始registry.json、EMBER2024_PE.model、ember2024_win64_temporal_local.model、features.py、pefile_warnings.txt。设置外部AEGISAV_MODEL_DIR及AEGISAV_ML_PYTHON；按requirements-ml-lock.txt准备独立运行环境。资产摘要和原2568维结构、阈值/路由不变。健康检查现在将资产校验和实际依赖/特征/两模型加载区分；缺失、错误和超时明确不可用，不计阴性。没有这些原资产时不以另一个下载模型冒充原部署。
