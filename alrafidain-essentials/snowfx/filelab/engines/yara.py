"""Engine 42: YARA-X rules from a local folder. Rule authors are shown with every match (DRL 1.1)."""
import importlib
import os

from ..engine import FileEngine, Unsupported, finding, register


@register
class Yara(FileEngine):
    id, number, name, version = "yara", 42, "YARA rules", "1.0"
    config: dict = {}

    def analyze(self, path):
        folder = self.config.get("rules")
        if not folder:
            raise Unsupported("no YARA rules folder is loaded")
        yara_x = importlib.import_module("yara_x")
        compiler, count = yara_x.Compiler(), 0
        for name in sorted(os.listdir(folder)):
            if name.lower().endswith((".yar", ".yara")):
                with open(os.path.join(folder, name), encoding="utf-8") as fh:
                    compiler.new_namespace(name)
                    compiler.add_source(fh.read())
                count += 1
        if not count:
            raise Unsupported("the rules folder holds no .yar files")
        scanner = yara_x.Scanner(compiler.build())
        out = []
        for rule in scanner.scan_file(path).matching_rules[:200]:
            meta = dict(rule.metadata)
            level = str(meta.get("severity", "")).lower()
            out.append(finding("match", level if level in ("low", "medium", "high") else "medium",
                               "YARA rule matched", rule=rule.identifier, file=rule.namespace,
                               author=str(meta.get("author", "not stated"))[:200]))
        return out
