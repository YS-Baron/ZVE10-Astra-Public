"""生成保留 GNU 符号哈希的一代 libObj.so。"""

from pathlib import Path
from tempfile import TemporaryDirectory

from elf_samehash_rename import rename


ROOT = Path(__file__).resolve().parents[2]
ORIGINAL_INIT = "Application_System_Init"
RENAMED_INIT = "Application_System_InjS"


def main():
    source = ROOT / "firmware" / "gen4" / "lib" / "libObj.so"
    output = ROOT / "build_out" / "libObj.so"
    output.parent.mkdir(parents=True, exist_ok=True)

    # 引导器按新名字查找一代入口。生成工具验证新名字可通过动态符号哈希解析。
    with TemporaryDirectory(dir=output.parent) as directory:
        candidate = Path(directory) / output.name
        rename(source, candidate, [ORIGINAL_INIT], mapping={ORIGINAL_INIT: RENAMED_INIT})
        candidate.replace(output)

    print(f"已生成 {output}，入口 {RENAMED_INIT} 的 GNU 哈希查找通过")


if __name__ == "__main__":
    main()
