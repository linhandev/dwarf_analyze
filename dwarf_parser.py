#!/usr/bin/env python3

from collections import defaultdict
import subprocess
import re
import csv
import sys
from typing import List, Dict, Union, Any, Tuple


def get_dwarf_segments() -> List[str]:
    """
    Step 1: Get all DWARF segments as a list of strings.
    Each segment is bounded by empty lines.
    """
    print("Step 1: Extracting DWARF segments...")

    # Run dwarfdump and capture output, save to file
    try:
        print("Running dwarfdump and saving to 'dump' file...")
        result = subprocess.run(
            ["dwarfdump", "--debug-info", "libkn.so"],
            capture_output=True,
            text=True,
            check=True,
        )

        # Save the dump output to file
        with open("dump", "w", encoding="utf-8") as f:
            f.write(result.stdout)

        print("Dump saved to 'dump' file")
        lines = result.stdout.split("\n")
    except subprocess.CalledProcessError as e:
        print(f"Error running dwarfdump: {e}")
        return []
    except FileNotFoundError:
        print("Error: dwarfdump command not found")
        return []

    # Split into segments based on empty lines
    segments: List[str] = []
    current_segment: List[str] = []

    for line in lines:
        if line.strip() == "":
            # Empty line - end of segment
            if current_segment:
                segments.append("\n".join(current_segment))
                current_segment = []
        else:
            current_segment.append(line)

    # Don't forget the last segment
    if current_segment:
        segments.append("\n".join(current_segment))

    print(f"Found {len(segments)} DWARF segments")

    return segments


prefix_to_component = {
    "/Users/ankodai/Documents/tencentvideo/compose-multiplatform-core/": "compose-multiplatform-core",
    "/Volumes/disk/git/kmp/kotlin22-ohos/": "kotlin-native",
    "/Users/woodyli/KotlinNative/kotlinx-atomicfu/": "kotlinx-atomicfu",
    "/Users/iverwang/Projects/kotlinx.coroutines/": "kotlinx-coroutines",
    "/Users/skymhzhang/zmh/git/skiko/skiko/": "skiko",
    "/Users/ankodai/Documents/tencentvideo/compose-multiplatform/": "compose-multiplatform",
    "/Volumes/disk/git/cmp/ovCompose-sample-ohos/": "business-code",
    "/Users/ankodai/Documents/tencentvideo/android-platform-frameworks-support/lifecycle/": "android-lifecycle",
}

def parse_segment_info(segment_text: str) -> Dict[str, Union[str, int]]:
    """
    Step 2: Parse a single segment to extract symbol information.
    Returns a dict with symbol name, size, file, and line.
    """
    info: Dict[str, Any] = {
        "symbol_name": "",
        "size": 0,
        "file": "",
        "line": "",
        "column": "",
        "tag_type": "",
        "low_pc": "",
        "high_pc": "",
        "ranges": [],  # list of (start, end) tuples as hex strings
        "component": "",
    }

    lines = segment_text.split("\n")

    for i, line in enumerate(lines):
        line = line.strip()

        # Extract tag type (DW_TAG_subprogram, DW_TAG_inlined_subroutine, etc.)
        if "DW_TAG_" in line:
            tag_match = re.search(r"DW_TAG_(\w+)", line)
            assert tag_match, f"Failed to find tag in line: {line}"
            info["tag_type"] = tag_match.group(1)

        # Extract symbol name
        elif "DW_AT_name" in line:
            name_match = re.search(r'DW_AT_name\s+\("([^"]+)"\)', line)
            if name_match and not info["symbol_name"]:  # Take first name found
                info["symbol_name"] = name_match.group(1)

        # Extract file path
        elif "DW_AT_decl_file" in line:
            file_match = re.search(r'DW_AT_decl_file\s+\("([^"]+)"\)', line)
            if file_match:
                info["file"] = file_match.group(1)

        # Extract line number (support both integer and quoted string)
        elif "DW_AT_decl_line" in line:
            line_match = re.search(r"DW_AT_decl_line\s+\((\d+)\)", line)
            if line_match:
                info["line"] = int(line_match.group(1))

        # Extract call file, line, column (overwrite file/line/column if not already set, else error and exit)
        elif "DW_AT_call_file" in line:
            if info["file"]:
                print('Error: info["file"] already set when processing DW_AT_call_file')
                exit(1)
            file_match = re.search(r'DW_AT_call_file\s+\("([^"]+)"\)', line)
            if file_match:
                info["file"] = file_match.group(1)

        elif "DW_AT_call_line" in line:
            if info["line"]:
                print('Error: info["line"] already set when processing DW_AT_call_line')
                exit(1)
            line_match = re.search(r"DW_AT_call_line\s+\((\d+)\)", line)
            if line_match:
                info["line"] = int(line_match.group(1))

        elif "DW_AT_call_column" in line:
            col_match = re.search(r"DW_AT_call_column\s+\((\d+)\)", line)
            if col_match:
                info["column"] = int(col_match.group(1))

        # Extract address ranges (DW_AT_ranges)
        elif "DW_AT_ranges" in line:
            ranges: List[Tuple[str, str]] = []
            # Look ahead in the following lines for range entries
            for j in range(i + 1, len(lines)):
                lookahead = lines[j].strip()
                range_match = re.match(r"\[(0x[0-9a-f]+), (0x[0-9a-f]+)\)", lookahead)
                if range_match:
                    start, end = range_match.group(1), range_match.group(2)
                    ranges.append((start, end))
                else:
                    # Stop when we hit a line that's not a range
                    break
            info["ranges"] = ranges

        # Extract low PC (start address)
        elif "DW_AT_low_pc" in line:
            pc_match = re.search(r"DW_AT_low_pc\s+\(0x([0-9a-f]+)\)", line)
            if pc_match:
                info["low_pc"] = pc_match.group(1)

        # Extract high PC (end address or size)
        elif "DW_AT_high_pc" in line:
            pc_match = re.search(r"DW_AT_high_pc\s+\(0x([0-9a-f]+)\)", line)
            if pc_match:
                info["high_pc"] = pc_match.group(1)

    # Calculate size from ranges if present, else from low/high pc
    if info["ranges"]:
        total_size = 0
        for start_addr, end_addr in info["ranges"]:
            try:
                total_size += int(end_addr, 16) - int(start_addr, 16)
            except ValueError:
                pass
        info["size"] = total_size
    elif info["low_pc"] and info["high_pc"]:
        try:
            low_pc_val = info["low_pc"]
            high_pc_val = info["high_pc"]
            if isinstance(low_pc_val, str) and isinstance(high_pc_val, str):
                low_addr = int(low_pc_val, 16)
                high_addr = int(high_pc_val, 16)
                info["size"] = high_addr - low_addr
        except ValueError:
            info["size"] = 0

    for component_prefix, component_name in prefix_to_component.items():
        if info["file"].startswith(component_prefix):
            info["component"] = component_name
            break
    if info['component'] == "":
        # If no component matched, set to "unknown"
        info["component"] = "unknown"
    return info


def parse_all_segments(segments: List[str]) -> List[Dict[str, Union[str, int]]]:
    """
    Step 2: Parse all segments and extract symbol information.
    Returns a list of dicts with symbol info.
    """
    print("Step 2: Parsing segments for symbol information...")

    symbol_infos: List[Dict[str, Union[str, int]]] = []

    for _, segment in enumerate(segments):
        info = parse_segment_info(segment)

        # Only include segments that have meaningful symbol information
        size_val = info["size"]
        if (info["symbol_name"] or info["tag_type"]) and (
            isinstance(size_val, int) and size_val > 0 or info["file"]
        ):
            symbol_infos.append(info)

    print(f"Extracted {len(symbol_infos)} symbol entries")
    return symbol_infos


def write_csv(
    symbol_infos: List[Dict[str, Union[str, int]]],
    output_file: str = "dwarf_symbols.csv",
) -> None:
    """
    Step 3: Write symbol information to CSV file.
    """
    print(f"Step 3: Writing to {output_file}...")

    fieldnames = [
        "symbol_name",
        "tag_type",
        "component",
        "size",
        "file",
        "line",
        "column",
        "low_pc",
        "high_pc",
        "ranges",
    ]

    with open(output_file, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()

        for info in symbol_infos:
            # Convert ranges to string for CSV
            info_copy = info.copy()
            if "ranges" in info_copy and info_copy["ranges"]:
                ranges_str = ";".join(
                    [f"[{start},{end})" for start, end in info_copy["ranges"]]
                )
                info_copy["ranges"] = ranges_str
            writer.writerow(info_copy)

    print(f"CSV written with {len(symbol_infos)} entries")


if __name__ == "__main__":
    print("DWARF Debug Info Parser")
    print("=" * 50)

    # Step 1: Get all segments
    segments = get_dwarf_segments()
    if not segments:
        print("No segments found. Exiting.")
        exit()

    # Step 2: Parse all segments
    symbol_infos = parse_all_segments(segments)
    if not symbol_infos:
        print("No symbol information extracted. Exiting.")
        exit()

    # Step 3: Write to CSV
    output_file = sys.argv[1] if len(sys.argv) > 1 else "dwarf_symbols.csv"
    write_csv(symbol_infos, output_file)

    # Show some stats
    print("\nSummary:")
    print(f"Total symbols: {len(symbol_infos)}")
    total_size = sum(
        info["size"]
        for info in symbol_infos
        if isinstance(info["size"], int) and info["tag_type"] != "compile_unit"
    )
    print(f"Total size: {total_size:,} bytes")

    # Count by tag type
    tag_counts: Dict[str, int] = defaultdict(int)
    size_by_tag: Dict[str, int] = defaultdict(int)
    for info in symbol_infos:
        tag = info["tag_type"]
        tag_counts[tag] += 1
        size_by_tag[tag] += info["size"]

    print("\n\nSymbols by tag type:")
    for tag in tag_counts:
        print(
            f"{tag}: {tag_counts[tag]} symbols, {size_by_tag[tag] / (1024 * 1024):.2f} MB total"
        )

    # Count by component
    component_counts: Dict[str, int] = defaultdict(int)
    size_by_component: Dict[str, int] = defaultdict(int)
    for info in symbol_infos:
        if info["tag_type"] != "subprogram":
            continue
        component = info.get("component", "unknown")
        component_counts[component] += 1
        size_by_component[component] += info["size"]

    print("\n\nSymbols by component:")
    for component in component_counts:
        print(
            f"{component}: {component_counts[component]} symbols, {size_by_component[component] / (1024 * 1024):.2f} MB total"
        )

    tot = 0
    for info in symbol_infos:
        if info["tag_type"] == "inlined_subroutine" and info.get("component", "unknown") == "kotlin-native":
            tot += info["size"]
    print(tot / 1024 / 1024)
