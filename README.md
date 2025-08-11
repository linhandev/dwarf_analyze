# dwarf_analyze

用于分析debug so中符号总体积的脚本

## 使用方法

可以分析 ovcomposesample 项目 ./gradlew publishDebugBinariesToHarmonyApp 打出来的 harmonyApp/entry/libs/arm64-v8a/libkn.so

项目无依赖，安装py3后运行

```shell
python dwarf_parser.py
```