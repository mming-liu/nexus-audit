"""M526：`rule_detectors` 拆分后的规则子包。

对外唯一入口仍是 `core.agents.rule_detectors`（兼容 facade）；本包内的
模块按内聚域组织，纯搬迁、不改判定逻辑：

  common         共享常量/正则/通用辅助（哈希、CORS、反序列化、SpEL…）
  java_web       Java SQLi 与污点传播辅助
  web_output     XSS 回显/模板/DB 写出辅助
  java_frameworks 诊断/密钥/XSS/重定向/SSRF/命令注入
  java_authz     路径穿越/XPATH/授权
  python_rules   Python 专属（SQLi/XSS/CMDi/authz/DRF）
  solidity       Solidity 核心（重入/访问控制/算术/未检查调用）
  web_misc       其余类目与 `verdict` 总调度
"""
