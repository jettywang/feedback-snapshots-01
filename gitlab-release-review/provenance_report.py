#!/usr/bin/env python3
"""GitLab CI 发布复核溯源报告。

对一份 GitLab CI YAML 输出三类信息：
  1. 实际送入校验的字段（merge key 展开后的完整 job 定义）；
  2. 每个字段的真实来源：本 job 直接定义（含行号），或复用自锚点（含锚点定义行号）；
  3. 明确尚待确认的内容：!reference 标签已解析为目标路径，但内容未实际读取，
     需仓库维护人确认。

--rename OLD=NEW 仅改变报告中的展示名；引用范围（锚点、行号、!reference 目标）
始终从原始解析结果推导，复制或重命名展示上的 job 不会改变它。
"""
from __future__ import annotations

import argparse
import sys

import ruamel.yaml

RESERVED_TOP_LEVEL = {
    "stages", "variables", "workflow", "include", "default",
    "image", "services", "before_script", "after_script", "cache",
}


class GitLabReference:
    """!reference 标签：可解析为对象，但目标内容未被实际读取。"""

    yaml_tag = "!reference"

    def __init__(self, target: list[str], line: int, col: int) -> None:
        self.target = target
        self.line = line
        self.col = col

    def __repr__(self) -> str:
        return f"!reference [{', '.join(self.target)}]"


def make_loader() -> ruamel.yaml.YAML:
    yaml = ruamel.yaml.YAML(typ="rt")

    def construct_reference(constructor, node):
        target = [item.value for item in node.value]
        return GitLabReference(
            target, node.start_mark.line + 1, node.start_mark.column + 1
        )

    yaml.constructor.add_constructor("!reference", construct_reference)
    return yaml


def render_value(value) -> str:
    if isinstance(value, GitLabReference):
        return repr(value)
    if isinstance(value, dict):
        return "{...}" if value else "{}"
    if isinstance(value, list):
        return "[" + ", ".join(render_value(v) for v in value) + "]"
    return repr(value)


def field_provenance(job_map):
    """产出 (字段名, 来源描述)。merged 字段按锚点定义处的行号定位。"""
    own_keys = {k for k, _ in job_map.non_merged_items()}
    for key in job_map:
        if key in own_keys:
            line = job_map.lc.data[key][0] + 1
            yield key, f"本 job 直接定义（第 {line} 行）"
        else:
            for merge_map in job_map.merge:
                if key in merge_map:
                    line = merge_map.lc.data[key][0] + 1
                    anchor = getattr(merge_map, "anchor", None)
                    anchor_name = f" &{anchor.value}" if anchor and anchor.value else ""
                    yield key, f"复用自锚点{anchor_name}（该键定义于第 {line} 行）"
                    break
            else:
                yield key, "来源未知"


def find_references(value, path):
    if isinstance(value, GitLabReference):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from find_references(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from find_references(item, f"{path}[{i}]")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", help="GitLab CI YAML 文件路径")
    parser.add_argument(
        "--rename",
        action="append",
        default=[],
        metavar="OLD=NEW",
        help="仅改报告展示名，不影响引用范围（可重复）",
    )
    args = parser.parse_args(argv)

    renames = dict(pair.split("=", 1) for pair in args.rename)

    with open(args.config, encoding="utf-8") as f:
        doc = make_loader().load(f)

    print(f"# GitLab CI 发布复核溯源报告\n文件: {args.config}\n")

    print("## 复用定义来源（隐藏键 / 锚点）")
    for key in doc:
        if isinstance(key, str) and key.startswith(".") and isinstance(doc[key], dict):
            body = doc[key]
            line = doc.lc.data[key][0] + 1
            anchor = getattr(body, "anchor", None)
            anchor_name = f"，锚点 &{anchor.value}" if anchor and anchor.value else ""
            fields = "、".join(str(k) for k in body)
            print(f"- `{key}` 定义于第 {line} 行{anchor_name}，提供字段: {fields}")
    print()

    pending = []
    for key in doc:
        if not isinstance(key, str) or key.startswith(".") or key in RESERVED_TOP_LEVEL:
            continue
        body = doc[key]
        if not isinstance(body, dict):
            continue
        display = renames.get(key, key)
        renamed_note = f"（展示名，原名 `{key}`）" if display != key else ""
        print(f"## Job: {display} {renamed_note}".rstrip())
        print("实际送入校验的字段（merge 展开后）:")
        for field, source in field_provenance(body):
            print(f"- {field} = {render_value(body[field])}")
            print(f"  来源: {source}")
        for ref_path, ref in find_references(body, f"{display}"):
            pending.append((ref_path, ref))
        print()

    print("## 明确尚待确认（!reference 已解析但未实读）")
    if not pending:
        print("- 无")
    for ref_path, ref in pending:
        print(
            f"- {ref_path}（第 {ref.line} 行）: !reference [{', '.join(ref.target)}]\n"
            "  状态: 标签已解析为目标路径，但内容未从任何文件实际读取，"
            "需仓库维护人确认"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
