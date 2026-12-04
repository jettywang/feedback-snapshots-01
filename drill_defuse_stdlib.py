"""可重复演练：defuse_stdlib() 对已持有入口与后查入口的不同影响。

用法：python3 drill_defuse_stdlib.py
脚本自动拉起一个干净子进程，在其中按真实启动顺序演练并打印报告。
只用正常的本地 XML；两条路径解析同一份文档，内容必须一致。
"""
import os
import subprocess
import sys

BENIGN_XML = '<root version="1"><item id="a">hello</item><item id="b">world</item></root>'


def child_main():
    import io
    import xml.etree.ElementTree as ET
    import xml.sax

    report = []
    log = report.append

    # ---- 阶段 1：启动早期，保存模块入口别名，应用登记解析工厂 ----
    EARLY_parse = ET.parse                 # 模块入口别名（函数对象）
    EARLY_fromstring = ET.fromstring
    EARLY_XMLParser = ET.XMLParser         # 解析器类别名
    EARLY_sax_make_parser = xml.sax.make_parser

    # 应用启动时登记的解析配置（工厂 + 入口）
    APP_CONFIG = {
        "parser_factory": ET.XMLParser,
        "parse_entry": ET.parse,
    }

    order = [
        ("1", "import xml.etree.ElementTree / xml.sax", "stdlib 原版"),
        ("2", "保存入口别名 EARLY_parse / EARLY_XMLParser / EARLY_sax_make_parser", "指向 stdlib 对象"),
        ("3", "应用登记 APP_CONFIG['parser_factory'/'parse_entry']", "指向 stdlib 对象"),
    ]

    # ---- 阶段 2：长进程启动检查，安装标准库全局保护 ----
    from defusedxml import defuse_stdlib
    defuse_stdlib()
    order.append(("4", "defusedxml.defuse_stdlib()", "猴子补丁替换模块属性"))

    # ---- 阶段 3：之后重新查找的入口 ----
    LATE_parse = ET.parse
    LATE_XMLParser = ET.XMLParser
    LATE_sax_make_parser = xml.sax.make_parser
    order.append(("5", "重新查找 ET.parse / ET.XMLParser / xml.sax.make_parser", "得到 defused 对象"))

    def describe(name, obj):
        mod = getattr(obj, "__module__", "?")
        qual = getattr(obj, "__qualname__", getattr(obj, "__name__", repr(obj)))
        return f"{name}: {mod}.{qual} id={id(obj)}"

    def describe_instance(name, inst):
        cls = type(inst)
        settings = {
            k: getattr(inst, k, "N/A")
            for k in ("forbid_dtd", "forbid_entities", "forbid_external")
        }
        log(f"  {name}: type={cls.__module__}.{cls.__qualname__} 设置={settings}")

    log("== 启动顺序表 ==")
    for step, action, note in order:
        log(f"  步骤{step}: {action}  ->  {note}")

    log("")
    log("== 实际对象记录：入口函数 ==")
    log("  " + describe("EARLY_parse(先前持有)", EARLY_parse))
    log("  " + describe("LATE_parse (之后重查)", LATE_parse))
    log(f"  同一对象? {EARLY_parse is LATE_parse}")
    log("  " + describe("APP_CONFIG['parse_entry']", APP_CONFIG["parse_entry"]))
    log(f"  应用登记项 == 重查入口? {APP_CONFIG['parse_entry'] is LATE_parse}")

    log("")
    log("== 实际对象记录：解析器实例（构造后实测类型与设置） ==")
    describe_instance("EARLY_XMLParser() 构造", EARLY_XMLParser())
    describe_instance("LATE_XMLParser()  构造", LATE_XMLParser())
    describe_instance("APP_CONFIG['parser_factory']() 构造", APP_CONFIG["parser_factory"]())

    log("")
    log("== 实际对象记录：xml.sax 解析器 ==")
    early_sax = EARLY_sax_make_parser()
    late_sax = LATE_sax_make_parser()
    log(f"  先前持有 make_parser() -> {type(early_sax).__module__}.{type(early_sax).__qualname__}")
    log(f"  之后重查 make_parser() -> {type(late_sax).__module__}.{type(late_sax).__qualname__}")

    # ---- 阶段 4：两条路径解析同一份正常本地 XML，内容必须一致 ----
    def canonical(source):
        tree = source.parse(io.StringIO(BENIGN_XML))
        root = tree.getroot()
        items = sorted((e.get("id"), e.text) for e in root.iter("item"))
        return (root.tag, root.get("version"), tuple(items))

    class EarlyPath:
        parse = staticmethod(EARLY_parse)

    class LatePath:
        parse = staticmethod(LATE_parse)

    doc_early = canonical(EarlyPath)
    doc_late = canonical(LatePath)
    log("")
    log("== 同文档内容校验（正常本地 XML） ==")
    log(f"  旧路径结果: {doc_early}")
    log(f"  新路径结果: {doc_late}")
    log(f"  内容一致? {doc_early == doc_late}")

    # ---- 阶段 5：值班结论 ----
    log("")
    log("== 值班辨认结论 ==")
    unprotected = []
    if EARLY_parse is not LATE_parse:
        unprotected.append("EARLY_parse / EARLY_fromstring（启动早期保存的模块入口别名）")
    if type(APP_CONFIG["parser_factory"]()) is not type(LATE_XMLParser()):
        unprotected.append("APP_CONFIG['parser_factory']（应用早先登记的解析工厂）")
    if APP_CONFIG["parse_entry"] is not LATE_parse:
        unprotected.append("APP_CONFIG['parse_entry']（应用早先登记的解析入口）")
    if type(early_sax) is not type(late_sax):
        unprotected.append("EARLY_sax_make_parser（启动早期保存的 sax 工厂别名）")
    for item in unprotected:
        log(f"  [未纳入保护] {item}")
    if type(early_sax) is type(late_sax):
        log("  [间接受保护] EARLY_sax_make_parser：别名本身未被替换，但 stdlib make_parser")
        log("               在调用时才按模块属性查找 ExpatParser，该类已被补丁替换，")
        log("               故实测构造出 DefusedExpatParser。请以实测类型为准，勿凭别名推断。")
    log("  [需重新登记] APP_CONFIG 全部条目：在 defuse_stdlib() 之后重新从模块属性取值登记")
    log("  [已纳入保护] 步骤4 之后通过模块属性重新查找到的一切入口")

    print("\n".join(report))


def main():
    env = dict(os.environ, DRILL_CHILD="1")
    result = subprocess.run(
        [sys.executable, os.path.abspath(__file__)],
        env=env, capture_output=True, text=True,
    )
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    sys.exit(result.returncode)


if os.environ.get("DRILL_CHILD") == "1":
    child_main()
elif __name__ == "__main__":
    main()
