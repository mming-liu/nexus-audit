"""M526：确定性算法强度判定（兼容外观层）。

原 `rule_detectors.py` 的 13,900 行实现已按内聚域拆到
`core/agents/detectors/`（common / java_web / web_output / java_frameworks /
java_authz / python_rules / solidity / web_misc）。本模块保留为**唯一对外
入口**：

  · 所有公开与私有符号（含常量、正则、函数）逐一 re-export；
  · 每个函数 / 类方法的 `__globals__` 被重绑定到本模块的命名空间，因此
    `rule_detectors._looks_python = ...` 这类猴子补丁对拆分后的实现**同样
    生效**（与原单文件语义一致）；
  · 判定逻辑零改动 —— 拆分只改代码位置，不改任何分支/常量。

拆分由 `tools/` 之外的构建脚本一次性完成，后续改规则仍可直接改子模块；
对外 import 路径保持 100% 向后兼容。
"""
from __future__ import annotations

import re
import types

from core.text_utils import strip_comments

from core.agents.detectors import common as _m_common
from core.agents.detectors import java_web as _m_java_web
from core.agents.detectors import web_output as _m_web_output
from core.agents.detectors import java_frameworks as _m_java_frameworks
from core.agents.detectors import java_authz as _m_java_authz
from core.agents.detectors import python_rules as _m_python_rules
from core.agents.detectors import solidity as _m_solidity
from core.agents.detectors import web_misc as _m_web_misc

_G = globals()


def _adopt_function(fn: types.FunctionType) -> types.FunctionType:
    if not isinstance(fn, types.FunctionType) or fn.__globals__ is _G:
        return fn
    new = types.FunctionType(fn.__code__, _G, fn.__name__,
                             fn.__defaults__, fn.__closure__)
    new.__kwdefaults__ = fn.__kwdefaults__
    new.__dict__.update(fn.__dict__)
    new.__qualname__ = fn.__qualname__
    new.__module__ = __name__
    return new


def _adopt_module(mod) -> None:
    mod_name = mod.__name__
    for name, value in list(vars(mod).items()):
        if name.startswith("__"):
            continue
        # 只重绑定**本模块定义**的函数；从 text_utils 等导进来的函数原样复制
        # （否则会给它们换上 facade globals，导入函数的内部引用就丢了）。
        if isinstance(value, types.FunctionType):
            if getattr(value, "__module__", "") == mod_name:
                value = _adopt_function(value)
        elif isinstance(value, type) and getattr(value, "__module__", "") == mod_name:
            for attr, member in list(vars(value).items()):
                if isinstance(member, types.FunctionType):
                    setattr(value, attr, _adopt_function(member))
        _G[name] = value


for _mod in (_m_common, _m_java_web, _m_web_output, _m_java_frameworks, _m_java_authz, _m_python_rules, _m_solidity, _m_web_misc):
    _adopt_module(_mod)
