# UCall's own checks, behind the settings the shared checks read.

settings(
    shared_sha256 = "8e8298b7509586725835b62c43c46aef4c13a4cbfe1938dc0e2af66836010c3e",
    project_name = "UCall",
    project_namespace = "unum::ucall",
    project_include_prefix = "ucall",
    sibling_projects = ["numkong", "stringzilla", "usearch", "forkunion", "smashtable", "ustore", "uform"],
    abbreviations_refused = ["hi", "lo", "bot", "acc", "accum", "tmp", "temp", "res", "bcast", "ext", "idx", "cnt", "buf", "len", "str", "val", "obj", "elem", "iter"],
    # Words a member access may repeat beyond the shared idioms, such as a symmetric link `rival->rival`.
    self_repeat_words_kept = ["rival", "value"],
    # Words no library C or C++ name carries as a whole snake_case word; the Vocabulary table in CONTRIBUTING.md
    # names the word that replaces each.
    identifier_words_refused = [],
    # Hand-over words no name carries in any language, split at camelCase too: say who owns a thing and until when.
    ownership_words_refused = ["lent", "lend", "lends", "lending", "lender", "borrow", "borrowed", "borrows", "borrowing", "loan", "lease"],
    # Names no library record member carries, trailing underscore stripped: say what it holds and when.
    member_names_refused = [],
    # Names the word lists above let pass: spellings of the languages and libraries called, qualified as `fu::pool_t`
    # or ending in `*` for a prefix.
    identifier_words_exempt = ["borrow", "borrow_mut", "borrow_raw", "Borrow", "BorrowMut", "Borrowed", "BorrowedFd", "BorrowedHandle"],
    # The static objects that predate the hardening rules; every static UCall keeps is a const table.
    static_objects_kept = [],
    # Patterns that start the names of the third-party APIs the code calls, as `st::` or `io_uring_`: no vocabulary
    # check judges such a name, nor a member of a value declared with its type.
    third_party_identifier_prefixes = ["yyjson_", "Py", "std::", "fmt::", "sz_", "sz::", "STRINGZILLA_", "fu_", "fu::", "FORKUNION_", "st::",
                                       "SMASHTABLE_", "io_uring_"],
    rustfmt_command = "cargo +stable fmt",
    std_collections_baseline_paths = [],
    # Uppercase non-cache CMake names this project publishes, and the third-party and toolchain inputs it sets.
    cmake_published_variables = [],
    cmake_third_party_variables = ["YYJSON_INSTALL", "FMT_MODULE", "CPACK_ARCHIVE_COMPONENT_INSTALL", "CPACK_COMPONENT_INCLUDE_TOPLEVEL_DIRECTORY", "CPACK_COMPONENTS_ALL", "CPACK_GENERATOR", "CPACK_PACKAGE_NAME", "CPACK_STRIP_FILES"],
    codegen_macro_prefix = "",
    # Its macro prefix, the headers that alone read the compiler's platform predefines, and the predefines beyond
    # the operating systems and compilers that its identity also answers.
    macro_prefix = "UCALL",
    identity_headers = ["c/ucall/types.h"],
    platform_predefines_refused = ["__x86_64__", "_M_X64", "__aarch64__", "_M_ARM64"],
    # The helpers that replace `std::min` and `std::max`, which spell no name `<windows.h>` takes as a macro.
    minmax_helpers = "fu::min_of or fu::max_of from types.hpp",
    # The one header whose helpers may call the device bit intrinsics, empty where the project has no device code.
    device_bit_helpers_path = "",
    # The libraries this one builds on, as an alternation of their macro prefixes, whose `_ARCH_` flags and GPU
    # generation targets belong to their own builds.
    library_macro_prefixes = ["NUMKONG", "STRINGZILLA"],
    # What a rejected owning container or string gives way to here.
    owning_replacements = "st::vector or sz::string_t with their status verbs",
    # The short namespace alias a harness may declare, beside the full namespace and the include prefix.
    project_namespace_alias = "uc",
    # The test files that are harness and own stdout, as shell patterns.
    stdout_harness_paths = ["test/harness.hpp", "test/main.cpp", "test/header_only.cpp"],
    # The directories whose C and C++ sources the three gates and the nesting limit judge.
    gated_source_directories = ["include", "src", "src_stub"],
    # Test and bench units waived to include a private header or source, each explained under CONTRIBUTING's
    # "Private Surface Waivers"; adding one is a decision for review, so it lands with the include it waives.
    private_surface_tests = ["test/harness.hpp", "test/io/queues.hpp", "test/network.hpp", "test/network/client.cpp", "test/network/loops.cpp", "test/network/resolving.cpp", "test/tunnel/crypto.cpp"],
    # The Python test files that are scaffolding, the only ones that may skip from inside a function.
    python_test_scaffolding_paths = ["test/conftest.py", "test/base.py"],
    # The GPU vendors whose `<PREFIX>_ARCH_<VENDOR>_` switches one unit may carry together, empty without GPU code.
    gpu_vendor_switches = [],
    # Whether the Shared Bindings checks, which only the engines with SDK bindings carry, judge this repository.
    shared_bindings = True,
    # The shared checks this repository never runs: its tree checks leave out the Zig formatter.
    replaced_checks = ["zig_fmt_clean"],
    # The files a `Release: vX.Y.Z` commit must carry the version in, checked site by site by commit-msg.
    release_sites = [
        {"kind": "equals", "path": "VERSION", "text": "{version}"},
        {"kind": "stamped", "path": "Cargo.toml", "text": "version = \"{version}\"", "prefix": "version = \""},
        {"kind": "stamped", "path": "pixi.toml", "text": "version = \"{version}\"", "prefix": "version = \""},
        {"kind": "stamped", "path": "mojo/pixi.toml", "text": "version = \"{version}\"", "prefix": "version = \""},
        {"kind": "line", "path": "c/ucall/types.h", "text": "#define UCALL_VERSION_MAJOR {major}", "label": "c/ucall/types.h:MAJOR"},
        {"kind": "line", "path": "c/ucall/types.h", "text": "#define UCALL_VERSION_MINOR {minor}", "label": "c/ucall/types.h:MINOR"},
        {"kind": "line", "path": "c/ucall/types.h", "text": "#define UCALL_VERSION_PATCH {patch}", "label": "c/ucall/types.h:PATCH"},
    ],
    # Paths no check judges: the selftest carries one violation per check by design, and the vendored
    # `c/<lib>/arrow_abi.h` and `python/dlpack.h` are Arrow's and DLPack's own text, kept verbatim.
    judging_exempt = [".githooks/selftest", ".githooks/*.star", "c/*/arrow_abi.h", "python/dlpack.h"],
)

# region UCall Rules

IDS_MISCASED = r"(^|[^A-Za-z0-9_.:])(id|ids|Id|Ids)([^A-Za-z0-9_(]|$)"
UCALL_C_SOURCES = ["*.c", "*.h", "*.hpp", "*.cpp", "*.cc", "*.cxx"]
UCALL_CPP_SOURCES = ["*.hpp", "*.cpp", "*.cc", "*.cxx"]
STATEMENT_COMMENT = r"^\s*(//|/\*|\*( |/|$))"

def _without_ids_noise(text):
    text = re.sub("`[^`]*`", "", text)
    text = re.sub("\"[^\"]*\"", "", text)
    return re.sub("->", " _arrow_", text)

def _ids_capitalized(c):
    miscased = []
    code = False
    last = 0
    for hit in c.hits(["id", "block"]):
        if hit.line == last:
            continue
        last = hit.line
        line = re.sub(r"https?://[^\s]*", "", hit.text)
        if re.search("@end(code|verbatim)", line):
            code = False
            continue
        if re.search("@(code|verbatim)", line):
            code = True
            continue
        if code:
            continue
        if re.match(r"\s*(//|/\*|\*)", line):
            comment = line
        else:
            position = line.find("//")
            if position < 0:
                continue
            comment = line[position:]
        comment = re.sub(r"@(p|c|a|ref|param|tparam)\s+[A-Za-z_][A-Za-z0-9_]*", "", _without_ids_noise(comment))
        if re.search(IDS_MISCASED, comment):
            miscased.append(hit.line)
    if not miscased:
        return []
    return [c.deny(miscased, "%s writes id or ids in a comment - the abbreviation is ID, plural IDs:" % c.path())]

check("ids_capitalized", _ids_capitalized, paths = UCALL_C_SOURCES + ["*.rs"], view = "raw", unless = ["block"],
      patterns = {"id": "(?i)id", "block": "@(end)?(code|verbatim)"})
example(rejects = "ids_capitalized", path = "include/ucall/probe.h", text = source_file("include/ucall/probe.h", """/** Reads the node id once. */
int probe(void);
"""))
example(accepts = "ids_capitalized", path = "include/ucall/probe.h", text = source_file("include/ucall/probe.h", """/** Reads the node ID once, as @c node_id spells it. */
int probe(int node_id);
"""))

def _ids_capitalized_prose(c):
    miscased = []
    fenced = False
    last = 0
    for hit in c.hits(["id", "fence"]):
        if hit.line == last:
            continue
        last = hit.line
        if c.has("fence", hit.line):
            fenced = not fenced
            continue
        if fenced or re.match("(    |\t)", hit.text):
            continue
        if re.search(IDS_MISCASED, _without_ids_noise(re.sub(r"https?://[^\s]*", "", hit.text))):
            miscased.append(hit.line)
    if not miscased:
        return []
    return [c.deny(miscased, "%s writes id or ids - the abbreviation is ID, plural IDs:" % c.path())]

check("ids_capitalized_prose", _ids_capitalized_prose, paths = ["*.md"], view = "raw", unless = ["fence"],
      patterns = {"id": "(?i)id", "fence": r"^\s*```"})
example(rejects = "ids_capitalized_prose", path = "docs/probe.md", text = "Each node carries an id.\n")
example(accepts = "ids_capitalized_prose", path = "docs/probe.md", text = "Each node carries an ID, read through `node.id`.\n")

# Reads the working file, as the Bash check's awk did, so a partly staged Markdown file is judged as it is on disk.
def _blank_line_runs(c):
    if not c.added():
        return []
    runs = []
    fence = False
    previous = 0
    for line in c.hit_lines(["fence", "blank"]):
        if c.has("fence", line):
            fence = not fence
        elif not fence:
            if line == previous + 1:
                runs.append("%d: consecutive blank lines" % line)
            previous = line
    if not runs:
        return []
    return [c.deny(runs, "%s separates paragraphs with more than one blank line - Markdown needs exactly one:" % c.path())]

check("blank_line_runs", _blank_line_runs, paths = ["*.md"], view = "raw", when = "always",
      patterns = {"fence": "^(```|~~~)", "blank": r"^\s*$"})
example(rejects = "blank_line_runs", path = "docs/probe.md", text = "First paragraph.\n\n\nSecond paragraph.\n")
example(accepts = "blank_line_runs", path = "docs/probe.md", text = """First paragraph.

```sh
echo one


echo two
```
""")

def _region_lengths(c):
    if not c.added():
        return []
    short = []
    opened = []
    for hit in c.hits(["open", "close"], scope = "file"):
        if c.has("open", hit.line):
            opened.append(hit)
        elif opened:
            region = opened.pop()
            if hit.line - region.line - 1 < 30:
                short.append("line %d: %s" % (region.line, region.text))
    if not short:
        return []
    return [c.deny(short, "%s has a #pragma region shorter than 30 lines - fold it into its neighbour:" % c.path())]

check("region_lengths", _region_lengths, paths = UCALL_C_SOURCES, view = "raw", when = "always",
      patterns = {"open": r"^\s*#pragma\s+region", "close": r"^\s*#pragma\s+endregion"})
example(rejects = "region_lengths", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """#pragma region Probes

inline int probe() { return 0; }

#pragma endregion Probes
"""))
example(accepts = "region_lengths", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """/** Folds into its neighbour rather than opening a region of its own. */
inline int probe() { return 0; }
"""))

def _index_children(t):
    """Each directory of the index, `.` for the root, with the directories right under it."""
    children = {}
    for path in t.files("index"):
        parts = path.split("/")
        for depth in range(len(parts) - 1):
            directory = "/".join(parts[:depth]) if depth else "."
            if not directory in children:
                children[directory] = []
            if not parts[depth] in children[directory]:
                children[directory].append(parts[depth])
    return children

fact("index_children", _index_children)

def _namespace_directories(c):
    path = c.path()
    directory = path[:path.rfind("/")] if "/" in path else "."
    allowed = " unum ucall ashvardanian numkong stringzilla forkunion smashtable "
    for name in directory.replace("/", " ").split():
        allowed += name + " " + name.split("_")[-1] + " "
    for name in c.fact("index_children").get(directory, []):
        allowed += name + " "
    modality = ""
    if re.match("include/ucall/.*/", path):
        modality = path.removeprefix("include/ucall/").split("/")[0]
    misplaced = []
    for hit in c.hits("namespace"):
        number = hit.line
        opened = re.sub(r"\s*\{.*", "", re.sub(r"^\s*namespace\s*", "", hit.text, 1), 1)
        if opened == "":
            misplaced.append("line %d: a nameless namespace" % number)
            continue
        if modality != "":
            if opened == "unum::ucall::" + modality:
                continue
            if (opened in ["unum::ucall", "ashvardanian", "numkong", "stringzilla", "forkunion", "smashtable"] and
                path == "include/ucall/utilities/types.hpp"):
                continue
            misplaced.append("line %d: namespace %s, not unum::ucall::%s" % (number, opened, modality))
            continue
        for name in opened.replace(":", " ").split():
            if not (" " + name + " ") in allowed:
                misplaced.append("line %d: namespace %s" % (number, name))
    if not misplaced:
        return []
    return [c.deny(misplaced, "%s opens a namespace no directory backs - use the directory's namespace, and `static` for file-local helpers:" % path)]

check("namespace_directories", _namespace_directories, paths = UCALL_C_SOURCES, view = "raw",
      patterns = {"namespace": r"^\s*namespace(\s+[A-Za-z_][A-Za-z0-9_:]*)?\s*\{"})
example(rejects = "namespace_directories", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """namespace stub {
inline int probe() { return 0; }
} // namespace stub
"""))
example(accepts = "namespace_directories", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """namespace unum::ucall {
inline int probe() { return 0; }
} // namespace unum::ucall
"""))

def _rust_modules(c):
    if not c.added():
        return []
    inline = []
    testing = 0
    last = 0
    for hit in c.hits(["test", "remap", "module"], scope = "file"):
        if hit.line == last:
            continue
        last = hit.line
        if c.has("test", hit.line):
            testing = hit.line
            continue
        if c.has("remap", hit.line):
            inline.append("line %d: #[path] remap" % hit.line)
        if c.has("module", hit.line):
            name = re.sub(r"\s*\{.*", "", re.sub(r".*mod\s+", "", hit.text, 1), 1)
            if not (name == "tests" and testing == hit.line - 1):
                inline.append("line %d: inline mod %s" % (hit.line, name))
    if not inline:
        return []
    return [c.deny(inline, "%s declares a module no file backs - move its items to the file root or into their own file:" % c.path())]

check("rust_modules", _rust_modules, paths = ["*.rs"], view = "raw", when = "always", patterns = {
    "test": r"^\s*#\[cfg\(test\)\]",
    "remap": r"^\s*#\[path\s*=",
    "module": r"^\s*(pub(\([a-z]+\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{",
})
example(rejects = "rust_modules", path = "rust/probe.rs", text = source_file("rust/probe.rs", "mod probe {}\n"))
example(accepts = "rust_modules", path = "rust/probe.rs", text = source_file("rust/probe.rs", """pub fn probe() {}

#[cfg(test)]
mod tests {}
"""))

def _verb_field_order(c):
    if not c.added():
        return []
    misordered = []
    commenting = False
    opened = 0
    names = []
    types = []
    output = []
    last = 0
    for hit in c.hits(["comment", "record", "field"], scope = "file"):
        if hit.line == last:
            continue
        last = hit.line
        number = hit.line
        line = re.sub(r"/\*.*\*/", "", hit.text, 1)
        if "/*" in line:
            commenting = True
        if commenting:
            if "*/" in line:
                commenting = False
            continue
        if re.match(r"typedef struct ucall_[a-z0-9_]+_t \{", line):
            opened = number
            names = []
            types = []
            output = []
            continue
        if opened and re.match(r"\} ucall_[a-z0-9_]+_t;", line):
            fields = line.split()
            name = re.sub(";$", "", fields[1] if len(fields) > 1 else "", 1)
            arena = 0
            for field in range(1, len(names) + 1):
                if names[field - 1] == "arena" and types[field - 1] == "ucall_arena_t":
                    arena = field
            if arena:
                block = arena
                for _ in range(arena):
                    if not (block > 1 and output[block - 2]):
                        break
                    block -= 1
                for field in range(1, len(names) + 1):
                    if output[field - 1] and field < block:
                        misordered.append("line %d: %s.%s lands apart from the outputs before arena" % (opened, name, names[field - 1]))
                    if field > arena and (output[field - 1] or names[field - 1] == "scalar"):
                        misordered.append("line %d: %s.%s follows arena" % (opened, name, names[field - 1]))
                    if field < arena and names[field - 1].startswith("outputs_"):
                        misordered.append("line %d: %s.%s precedes arena" % (opened, name, names[field - 1]))
            opened = 0
            continue
        if opened and re.search(r";\s*$", line):
            declaration = re.sub(r"^\s+", "", re.sub(r";\s*$", "", line, 1), 1)
            field_name = re.sub(r".*[\s*]", "", declaration, 1)
            field_type = re.sub(r"[\s*]+$", "", re.sub("[A-Za-z0-9_]+$", "", declaration, 1), 1)
            pointer = re.search(r"\*\s*[A-Za-z0-9_]+$", declaration) != None
            names.append(field_name)
            types.append(field_type)
            output.append(pointer and (field_type.endswith("_view_t") or field_type == "size_t" or
                                       re.search(r"\*\*\s*[A-Za-z0-9_]+$", declaration) != None))
    if not misordered:
        return []
    return [c.deny(misordered, "%s orders a verb's fields out of reads, writes, arena, knobs and observers:" % c.path())]

# Only comment markers, a verb struct's first and last lines, and field declarations move the parse.
check("verb_field_order", _verb_field_order, paths = ["c/ucall/*.h"], view = "raw", when = "always",
      patterns = {"comment": r"/\*|\*/", "record": r"^(typedef struct|\}) ucall_", "field": r";\s*$"})
example(rejects = "verb_field_order", path = "c/ucall/probe.h", text = source_file("c/ucall/probe.h", """typedef struct ucall_probe_t {
    ucall_arena_t arena;
    ucall_f32_view_t *results;
} ucall_probe_t;
"""))
example(accepts = "verb_field_order", path = "c/ucall/probe.h", text = source_file("c/ucall/probe.h", """typedef struct ucall_probe_t {
    ucall_f32_view_t *results;
    ucall_arena_t arena;
} ucall_probe_t;
"""))

check("substring_assertions", paths = ["*.py", "*.pyi", "*.rs"], view = "raw", patterns = {
    "fragment": r"pytest\.raises\([^)]*match=|[" + "\"'" + r"] in (repr|str)\(|(repr|str)\([^)]*\)\.(startswith|endswith)\(|" +
                r"\.to_string\(\)\.(contains|starts_with|ends_with)\(|\.message\.(contains|starts_with|ends_with)\(",
}, message = "{path} asserts on a fragment of a repr or a message - compare the whole value, its fields, or the exception:")
example(rejects = "substring_assertions", path = "python/probe.py", text = source_file("python/probe.py", """import pytest


def probe():
    raise ValueError("bad")


def test_probe():
    with pytest.raises(ValueError, match="bad"):
        probe()
"""))
example(accepts = "substring_assertions", path = "python/probe.py", text = source_file("python/probe.py", """import pytest


def probe():
    raise ValueError("bad")


def test_probe():
    with pytest.raises(ValueError):
        probe()
"""))

check("doxygen_in_line_comments", paths = UCALL_C_SOURCES, view = "raw", patterns = {
    "comment": r"(^|[^:])//[^/!]",
    "command": r"//[^/!].*\s@(brief|param|tparam|returns?|ref|see|note|c|p|b)\b",
}, message = "{path} uses a Doxygen command in a // comment, which Doxygen never parses - quote code in backticks:")
example(rejects = "doxygen_in_line_comments", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """inline int probe(int count) {
    // Reads @p count entries.
    return count;
}
"""))
example(accepts = "doxygen_in_line_comments", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """inline int probe(int count) {
    // Reads `count` entries.
    return count;
}
"""))

check("doxygen_trailers", paths = UCALL_C_SOURCES, view = "raw", patterns = {"trailer": "//!"},
      message = "{path} documents with a //! trailer - write /** ... */ above a member, or // after a statement:")
example(rejects = "doxygen_trailers", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "constexpr int probe_value = 0; //! The value.\n"))
example(accepts = "doxygen_trailers", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "constexpr int probe_value = 0; // Read by every call.\n"))

check("qualified_namespace", paths = UCALL_CPP_SOURCES, exclude = ["test/harness.hpp"], view = "raw", patterns = {
    "spelled": "unum::ucall::",
    "comment": r"^\s*(\*|//|/\*)",
    "declared": r"namespace [a-z_]+ = unum::ucall(::[a-z_]+)*;|(using )?namespace unum::ucall(::[a-z_]+)*( \{|;)$|^\} // namespace unum::ucall",
    "foreign": r"struct (std|fmt)::[A-Za-z_]+<([^<>]*, *)?unum::ucall::|using type = typename unum::ucall::|operator\(\)\(unum::ucall::",
}, unless = ["comment", "declared", "foreign"],
   message = "{path} spells unum::ucall:: in full - the name is already in scope through an alias like `us`,\n" +
             "            a `using` directive, or the enclosing namespace; only std::hash<unum::ucall::utilities::uuid128_t> earns it:")
example(rejects = "qualified_namespace", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int probe(unum::ucall::utilities::uuid128_t key) { return 0; }\n"))
example(accepts = "qualified_namespace", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """namespace util = unum::ucall::utilities;
inline int probe(util::uuid128_t key) { return 0; }
"""))

OPENED_NAMESPACE = r"(^|[^A-Za-z0-9_])namespace(\s+[A-Za-z_][A-Za-z0-9_:]*)?\s*\{"

def _opened_namespace(text):
    """The name an `OPENED_NAMESPACE` match opens, `<anonymous>` for none."""
    name = re.sub(r"\s*\{$", "", re.sub(r"^.*namespace\s*", "", text, 1), 1)
    return "<anonymous>" if name == "" else name

def _top_level_namespaces(lines):
    """The namespaces a C++ source opens at file scope, as `[line, name]`, past comments, literals and directives."""
    found = []
    continued = False
    state = ""
    depth = 0
    for number, line in enumerate(lines, 1):
        if continued:
            continued = line.endswith("\\")
            continue
        code = ""
        position = 0
        for _ in range(len(line)):
            if position >= len(line):
                break
            character = line[position]
            pair = line[position:position + 2]
            if state == "block":
                if pair == "*/":
                    state = ""
                    position += 1
                position += 1
                continue
            if state != "":
                if character == "\\":
                    position += 1
                elif character == state:
                    state = ""
                position += 1
                continue
            if pair == "//":
                break
            if pair == "/*":
                state = "block"
                position += 2
                continue
            if character == "\"" or character == "'":
                state = character
                position += 1
                continue
            code += character
            position += 1
        if state != "block":
            state = ""
        if re.match(r"\s*#", code):
            continued = line.endswith("\\")
            continue
        if depth == 0:
            match = re.search(OPENED_NAMESPACE, code)
            if match:
                found.append([number, _opened_namespace(match.group(0))])
        depth += code.count("{") - code.count("}")
    return found

def _namespace_reopened(c):
    if not c.added():
        return []
    # A name the comment-blanked lines open only once, the lexer below can never see reopened.
    names = [_opened_namespace(hit.text[hit.start:hit.end]) for hit in c.hits("namespace", scope = "file")]
    if not [name for index, name in enumerate(names) if name in names[:index]]:
        return []
    lines = c.lines()
    opened = {}
    reopening = {}
    for entry in _top_level_namespaces(lines):
        if entry[1] in opened:
            reopening[entry[0]] = entry[1]
        opened[entry[1]] = True
    reopened = []
    for line in sorted(reopening.keys()):
        foreign = False
        for gap in range(line - 1, 0, -1):
            if re.search("^\\} // namespace " + reopening[line] + "$", lines[gap - 1] if gap <= len(lines) else ""):
                break
            if re.search("^struct (fmt|std)::[a-z_]+<", lines[gap - 1] if gap <= len(lines) else ""):
                foreign = True
        if not foreign:
            reopened.append("%s:%d: reopens namespace %s" % (c.path(), line, reopening[line]))
    if not reopened:
        return []
    return [c.deny(reopened, "%s reopens namespace %s - keep includes in the preamble and open each namespace once:" % (c.path(), reopened[-1].split("namespace ")[-1]))]

check("namespace_reopened", _namespace_reopened, paths = ["test/*.hpp", "bench/*.hpp"], view = "code", when = "always",
      patterns = {"namespace": OPENED_NAMESPACE})
example(rejects = "namespace_reopened", path = "test/probe.hpp", text = source_file("test/probe.hpp", """namespace unum::ucall::test {
int first;
} // namespace unum::ucall::test

namespace unum::ucall::test {
int second;
} // namespace unum::ucall::test
"""))
example(accepts = "namespace_reopened", path = "test/probe.hpp", text = source_file("test/probe.hpp", """namespace unum::ucall::test {
int first;
int second;
} // namespace unum::ucall::test
"""))

check("trailing_returns", paths = UCALL_C_SOURCES, view = "raw", patterns = {
    "arrow": r"^\s*((static|inline|constexpr|friend)\s+)*auto\s+[A-Za-z_].*->\s|^\s*->\s",
    "lambda": r"\[[^\]]*\]\s*\(|requires|concept",
}, unless = ["lambda"], message = "{path} declares a trailing return type - write `status_t insert(key_t key)`,\n" +
                                  "            not `auto insert(key_t key) -> status_t`:")
example(rejects = "trailing_returns", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", "auto probe(int key) -> int;\n"))
example(accepts = "trailing_returns", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """int probe(int key);
inline int twice(int key) { return [](int value) -> int { return value * 2; }(key); }
"""))

check("redundant_nodiscard", paths = UCALL_CPP_SOURCES, view = "raw", unless = ["record"], patterns = {
    "nodiscard": r"\[\[nodiscard\]\]\s+((static|inline|constexpr|virtual)\s+)*(status_t|expected<)",
    "record": "struct|enum",
}, message = "{path} repeats [[nodiscard]] on a status_t/expected signature - both types are\n" +
             "            marked [[nodiscard]] themselves, so drop the annotation:")
example(rejects = "redundant_nodiscard", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", "[[nodiscard]] status_t probe();\n"))
example(accepts = "redundant_nodiscard", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", "[[nodiscard]] int probe();\n"))

def _expected_bindings(c):
    participle = [hit for hit in c.hits("participle")
                  if not c.has("parser", hit.line) and not c.has("status", hit.line) and not c.has("comment", hit.line)]
    suffixed = [hit for hit in c.hits("suffixed") if not c.has("comment", hit.line)]
    if not participle and not suffixed:
        return []
    return [c.deny(participle + suffixed, "%s binds an expected as [payload, participle] - the status half is `status` or `<verb>_status`:" % c.path())]

check("expected_bindings", _expected_bindings, paths = UCALL_CPP_SOURCES, view = "raw", unless = ["parser", "status", "comment"], patterns = {
    "participle": r"auto( const)?&? \[[a-z_]+, [a-z_]+\] =",
    "suffixed": r"auto( const)?&? \[[a-z_]+_status, ",
    "parser": r"\b(from_chars|to_chars|format_to_n)\(",
    "status": r"auto( const)?&? \[[a-z_]+, (status|[a-z]+(_[a-z]+)*_status)\] =",
    "comment": STATEMENT_COMMENT,
})

# String contents are blank in the prose view, so a macro named inside a literal stays quiet.
check("c_limit_macros", paths = UCALL_CPP_SOURCES, view = "prose", unless = ["note"], patterns = {
    "macro": r"\b(INFINITY|NAN|HUGE_VALF?|SIZE_MAX|PTRDIFF_(MAX|MIN)|U?INT(8|16|32|64)?_(MAX|MIN)|U?L?LONG_(MAX|MIN)|(FLT|DBL)_(MAX|MIN|EPSILON))\b",
    "note": r"^\s*(#|//|/\*|\*( |/|$))",
}, message = "{path} spells a C limit macro - write std::numeric_limits<type>::lowest(), (std::numeric_limits<type>::max)(),\n" +
             "            quiet_NaN() or infinity():")
example(rejects = "c_limit_macros", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", "inline std::size_t probe() { return SIZE_MAX; }\n"))
example(accepts = "c_limit_macros", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline std::size_t probe() { return (std::numeric_limits<std::size_t>::max)(); }\n"))

check("stl_streams", paths = UCALL_CPP_SOURCES, view = "raw", patterns = {
    "stream": r"std::[a-z_]*stream|std::(cout|cerr|cin|clog|endl)\b|#\s*include\s*<(iostream|sstream|fstream|ostream|istream|iomanip)>",
}, message = "{path} uses C++ iostreams - print through fmt::, read files through C stdio or mmap:")
example(rejects = "stl_streams", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", "#include <iostream>\n"))
example(accepts = "stl_streams", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", "#include <fmt/core.h>\n"))

check("ranges_templates", paths = ["c/ucall/*.h", "src/*.cpp", "src/*.hpp"], view = "raw", unless = ["comment"], patterns = {
    "ranges": r"\bstd::(ranges|views)::|#\s*include\s*<(ranges|algorithm)>",
    "comment": STATEMENT_COMMENT,
}, message = "{path} pulls the std::ranges templates into the library - copy with std::memcpy, fill with a loop\n" +
             "            or std::memset, and include neither <algorithm> nor <ranges>:")
example(rejects = "ranges_templates", path = "src/probe.hpp", text = source_file("src/probe.hpp", "#include <algorithm>\n"))
example(accepts = "ranges_templates", path = "src/probe.hpp", text = source_file("src/probe.hpp", "#include <cstring>\n"))

def _rebuilds_range(line):
    """Whether a line rebuilds a range from its own `.data()` and `.size()`, the same expression feeding both."""
    for start in range(len(line)):
        if not re.match("[A-Za-z_]", line[start]):
            continue
        if not re.search(r"(\{|(span|string_view|_view_t|_span_t)(<.*>)?( const)?( [a-z_]+)? *\() *$", line[:start]):
            continue
        for end in range(start + 1, len(line) + 1):
            if end > start + 1 and not re.match("[A-Za-z0-9_.()>-]", line[end - 1]):
                break
            expression = line[start:end]
            data = re.match(r"(\.|->)data\(\), *", line[end:])
            if data == None:
                continue
            rest = line[end + data.end():]
            if rest.startswith(expression) and re.match(r"(\.|->)size\(\) *[})]", rest[len(expression):]):
                return True
    return False

def _range_reconstruction(c):
    rebuilt = []
    for hit in c.hits("rebuilt"):
        if not hit.line in rebuilt and _rebuilds_range(hit.text):
            rebuilt.append(hit.line)
    if not rebuilt:
        return []
    return [c.deny(rebuilt, "%s rebuilds a range from its own .data()/.size() - pass the range itself,\n" % c.path() +
                            "            or add the missing accessor or conversion:")]

# `types.hpp` hosts `to_span`, the very conversion this check points to, so its definition is the one rebuild allowed.
check("range_reconstruction", _range_reconstruction, paths = UCALL_CPP_SOURCES, exclude = ["include/ucall/utilities/types.hpp"],
      view = "raw", patterns = {"rebuilt": r"data\(\), *[A-Za-z_].*size\(\)"})
example(rejects = "range_reconstruction", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline void probe(span_t values) { consume(std::span<int const>(values.data(), values.size())); }\n"))
example(accepts = "range_reconstruction", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline void probe(span_t values) { consume(values); }\n"))

check("data_null_probe", paths = UCALL_CPP_SOURCES, view = "raw", patterns = {"probe": r"![A-Za-z_][A-Za-z0-9_.]*\.data\(\)|\.data\(\) *== *nullptr"},
      message = "{path} probes emptiness through .data() - write `if (values.empty())`:")
example(rejects = "data_null_probe", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", "inline bool probe(span_t values) { return !values.data(); }\n"))
example(accepts = "data_null_probe", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", "inline bool probe(span_t values) { return values.empty(); }\n"))

check("call_chained_subscript", paths = UCALL_CPP_SOURCES, view = "raw", patterns = {"subscript": r"[A-Za-z0-9_>]\([^()]*\)\["},
      message = "{path} subscripts a call result - write matrix(row, column) or results[index],\n" +
                "            never results.data()[index]:")
example(rejects = "call_chained_subscript", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int probe(matrix_t matrix) { return matrix.entry(0)[1]; }\n"))
example(accepts = "call_chained_subscript", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int probe(matrix_t matrix, int *owner) { return matrix(0, 1) + (*owner)[1]; }\n"))

check("call_chained_call", paths = UCALL_CPP_SOURCES, view = "raw", unless = ["operator"],
      patterns = {"call": r"[A-Za-z0-9_>]\(\)\(", "operator": r"operator\(\)\("},
      message = "{path} calls a call result - slice an owning tensor directly, or name the first result:")
example(rejects = "call_chained_call", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline void probe(tensor_t values) { values.view()(range, slice); }\n"))
example(accepts = "call_chained_call", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline void probe(tensor_t values) { values(range, slice); }\n"))

# A `.cxx` unit gets no comment-blanked view, so these two checks have never judged one.
check("call_value_unwrap", paths = UCALL_CPP_SOURCES, exclude = ["*.cxx"], view = "code", patterns = {"value": r"\)\.value\b([^(]|$)"},
      message = "{path} unwraps a call result with .value; bind it as auto [value, status] = call(...),\n" +
                "            and check the status:")
example(rejects = "call_value_unwrap", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int probe(text_t text) { return parse(text).value; }\n"))
example(accepts = "call_value_unwrap", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp",
        "inline int probe(text_t text) { auto [value, status] = parse(text); static_assert(std::is_same_v<int, int> && std::is_integral<int>::value, \"The parsed value stays an int, so callers read it as one\"); return value; }\n"))

check("expected_local_binding", paths = UCALL_CPP_SOURCES, exclude = ["*.cxx"], view = "code", unless = ["keyword"], patterns = {
    "local": r"^\s*([A-Za-z_]+::)?expected<[^()]*>(\s+const)?\s+[A-Za-z_][A-Za-z0-9_]*\s*(=|\{)\s*[A-Za-z_]",
    "keyword": r"^\s*(return|using|typedef|template)\b",
}, message = "{path} declares an expected<…> local; bind it as auto [value, status] = call(...):")
example(rejects = "expected_local_binding", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "    util::expected<matrix_t> made = matrix_t::make(2, 3);\n"))
example(rejects = "expected_local_binding", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "    expected<refine_report_t> const healed = heal_(shard_plans_);\n"))
example(rejects = "expected_local_binding", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "    sz::expected<text_t> joined {text_t::make(\"a\")};\n"))
example(accepts = "expected_local_binding", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "    auto [matrix, status] = matrix_t::make(2, 3);\n"))
example(accepts = "expected_local_binding", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "expected<index_t> make(config_t const &config) noexcept;\n"))
example(accepts = "expected_local_binding", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "    expected<cursor_t> cursor_init(std::span<key_t const> starts = {}) const noexcept;\n"))
example(accepts = "expected_local_binding", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "    expected<index_t> built {};\n    expected<index_t> assigned = {};\n"))
example(accepts = "expected_local_binding", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "    expected<response_t> response {{}, status_t {status_code_t::would_block_k}};\n"))

check("iterator_laundering", paths = UCALL_C_SOURCES, view = "raw", patterns = {"laundered": r"&\*[A-Za-z_]"},
      message = "{path} launders an iterator through &* - write `values.data() + offset`, or address the element:")
example(rejects = "iterator_laundering", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int *probe(iterator_t first) { return &*first; }\n"))
example(accepts = "iterator_laundering", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int *probe(span_t values, int offset) { return values.data() + offset; }\n"))

def _preprocessor_nesting(c):
    tangled = []
    pending = ""
    pending_line = 0
    guarded = 0
    level = 0
    opened_any = False
    chain = {}
    holds = {}
    inner_chain = {}
    touched = {}
    for hit in c.hits("directive", scope = "file"):
        number = hit.line
        line = hit.text
        if pending != "" and all([c.has("blank", between) for between in range(pending_line + 1, number)]):
            fields = [field for field in re.split("[ \t]+", line) if field != ""]
            if fields[0] == "#define" and len(fields) > 1 and fields[1] == pending:
                guarded = 1
        pending = ""
        directive = re.sub(r"^\s*#\s*", "", line, 1)
        keyword = re.sub("[^a-z].*$", "", directive, 1)
        added = c.is_added(number)
        if keyword in ["if", "ifdef", "ifndef"]:
            level += 1
            chain[level] = False
            holds[level] = False
            inner_chain[level] = False
            touched[level] = added
            if level == 1 and keyword == "ifndef" and not opened_any:
                pending = re.sub(r"\s.*$", "", re.sub(r"^ifndef\s+", "", directive, 1), 1)
                pending_line = number
            opened_any = True
            if level > 1:
                holds[level - 1] = True
            if level - guarded > 2 and touched[level]:
                tangled.append("line %d: opens a third conditional level - fold two conditions into one line" % number)
            continue
        if keyword == "elif" and level:
            chain[level] = True
            if added:
                touched[level] = True
            continue
        if keyword == "else" and level:
            if added:
                touched[level] = True
            continue
        if keyword == "endif" and level:
            if added:
                touched[level] = True
            is_guard = level == 1 and guarded
            if not is_guard and touched[level] and chain[level] and inner_chain[level]:
                tangled.append("line %d: closes an #elif chain that holds another #elif chain" % number)
            if not is_guard and touched[level] and holds[level] and not re.search(r"//\s*[^\s]", line):
                tangled.append("line %d: closes a conditional that holds another - name it: #endif // <condition>" % number)
            if level > 1:
                if chain[level]:
                    inner_chain[level - 1] = True
                if touched[level]:
                    touched[level - 1] = True
            if is_guard:
                guarded = 0
            level -= 1
    if not tangled:
        return []
    return [c.deny(tangled, "%s tangles its preprocessor conditionals - two levels at most, no #elif chain inside another,\n" % c.path() +
                            "            and an #endif closing a nested pair names its condition:")]

# Every finding needs an added directive, and the guard's `#define` must follow its `#ifndef` past blank lines only.
check("preprocessor_nesting", _preprocessor_nesting, paths = UCALL_C_SOURCES, view = "raw", unless = ["blank"],
      patterns = {"directive": r"^\s*#", "blank": r"^[ \t]*$"})

example(rejects = "preprocessor_nesting", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """#if PROBE_FIRST
#if PROBE_SECOND
#if PROBE_THIRD
inline int probe() { return 3; }
#endif // PROBE_THIRD
#endif // PROBE_SECOND
#endif // PROBE_FIRST
"""))
example(accepts = "preprocessor_nesting", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """#if PROBE_FIRST
#if PROBE_SECOND
inline int probe() { return 2; }
#endif
#endif // PROBE_FIRST
"""))
# A CRLF guard keeps its `\r` in the `#define` field, so the guard goes uncounted and two inner levels make three.
example(rejects = "preprocessor_nesting", path = "include/@project_include_prefix@/probe.hpp", text = source_file("include/@project_include_prefix@/probe.hpp",
        "#ifndef PROBE_HPP\r\n#define PROBE_HPP\r\n#if PROBE_FIRST\r\n#if PROBE_SECOND\r\ninline int probe() noexcept { return 2; }\r\n" +
        "#endif // PROBE_SECOND\r\n#endif // PROBE_FIRST\r\n#endif // PROBE_HPP\r\n"))

REQUIRED_NAME = r"[A-Za-z_][A-Za-z0-9_:]*(<[^()&|]*>)?"

def _requires_clauses(c):
    verdicts = []
    negated = c.hits("negated")
    if negated:
        verdicts.append(c.deny(negated, "%s opens a requires-clause with a negation - leave the fallback unconstrained, name the\n" % c.path() +
                                        "            alternative as a concept of its own, or branch with if constexpr:"))
    wrapped = c.hits("wrapped")
    if wrapped:
        verdicts.append(c.deny(wrapped, "%s wraps plain names in parentheses - write `requires concept<type_> && other<type_>`:" % c.path()))
    return verdicts

check("requires_clauses", _requires_clauses, paths = UCALL_CPP_SOURCES, view = "raw", patterns = {
    "negated": r"^[^/*]*requires\s*\(\s*!",
    "wrapped": r"^[^/*]*requires\s*\(\s*" + REQUIRED_NAME + r"(\s*(&&|\|\|)\s*" + REQUIRED_NAME + r")*\s*\)\s*$",
})
example(rejects = "requires_clauses", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """template <typename type_>
    requires (!bounded<type_>)
struct probe {};
"""))
example(accepts = "requires_clauses", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """template <typename type_>
    requires bounded<type_> && other<type_>
struct probe {};
"""))

def _mutable_and_const_cast(c):
    if not c.added():
        return []
    hits = [hit for hit in c.hits("cast", scope = "file") if not c.has("note", hit.line) and
            not "standard_atomic_ref(value_type_ const& word) noexcept : word_(const_cast<value_type_&>(word))" in hit.text]
    if not hits:
        return []
    return [c.deny(hits, "%s writes through const - make the member that locks or writes non-const; a const reader loads\n" % c.path() +
                         "            through standard_atomic_ref<T const>, the only const_cast allowed:")]

check("mutable_and_const_cast", _mutable_and_const_cast, paths = UCALL_CPP_SOURCES, view = "prose", when = "always",
      patterns = {"cast": r"\bmutable\b|\bconst_cast\b", "note": r"^\s*(//|/\*|\*)"})

example(rejects = "mutable_and_const_cast", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int &probe(int const &value) { return const_cast<int &>(value); }\n"))
example(accepts = "mutable_and_const_cast", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """/** Takes the mutable span rather than reaching for const_cast. */
inline int &probe(int &value) { return value; }
"""))

check("gcc_atomics", paths = UCALL_CPP_SOURCES, view = "raw", patterns = {"builtin": "__atomic_[a-z_]+|__builtin_[a-z_]+|__ATOMIC_[A-Z_]+"},
      message = "{path} uses a GCC atomic builtin - write std::atomic_ref{word}.load(std::memory_order_acquire),\n" +
                "            naming the memory order at every access:")
example(rejects = "gcc_atomics", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int probe(int *word) { return __atomic_load_n(word, __ATOMIC_ACQUIRE); }\n"))
example(accepts = "gcc_atomics", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline int probe(int *word) { return atomic_ref_t {*word}.load(std::memory_order_acquire); }\n"))

check("python_version_probe", paths = ["*.py", "*.pyi"], view = "raw", patterns = {"version": r"sys\.version[^_]"},
      message = "{path} parses `sys.version`, a human-readable string - use `sys.version_info` for\n" +
                "            comparisons or `platform.python_version()` for display:")
example(rejects = "python_version_probe", path = "python/probe.py", text = source_file("python/probe.py", '''import sys

BANNER = "Python " + sys.version.split()[0]
"""The banner the tool prints."""
'''))
example(accepts = "python_version_probe", path = "python/probe.py", text = source_file("python/probe.py", '''import sys

MODERN = sys.version_info >= (3, 10)
"""Whether the interpreter is recent."""
'''))

check("python_array_annotations", paths = ["*.py", "*.pyi"], view = "raw", unless = ["comment"],
      patterns = {"annotation": r"(->|:)[^=#]*\b(np|numpy)\.ndarray\b", "comment": r"^\s*#"},
      message = "{path} annotates a bare np.ndarray - name the dtype, as npt.NDArray[np.float32], or take\n" +
                "            npt.ArrayLike for inputs:")
example(rejects = "python_array_annotations", path = "python/probe.py", text = source_file("python/probe.py", """import numpy as np


def probe(values: np.ndarray) -> int:
    return len(values)
"""))
example(accepts = "python_array_annotations", path = "python/probe.py", text = source_file("python/probe.py", """import numpy.typing as npt


def probe(values: npt.ArrayLike) -> int:
    return len(values)
"""))

def _allocating_new(c):
    allocations = []
    for hit in c.hits("allocation"):
        if hit.line in allocations or re.search(r"^\s*(\*|//)", hit.text) or re.search(r"//\s*allocator primitive\s*$", hit.text):
            continue
        line = re.sub("//.*$", "", re.sub(r"/\*.*\*/", "", re.sub("\"[^\"]*\"", "", hit.text)), 1)
        if re.search(r"::operator\s+(new|delete)|new\s*\(\s*std::nothrow|new\s+[A-Za-z_]|(^|[^_A-Za-z0-9])delete\s*(\[\s*\])?\s+[A-Za-z_]", line):
            allocations.append(hit.line)
    if not allocations:
        return []
    return [c.deny(allocations, "%s allocates with bare new or delete - use the owning allocator; placement construction is allowed:" % c.path())]

check("allocating_new", _allocating_new, paths = ["include/ucall/*.hpp", "src/*.cpp", "src/*.hpp"], view = "raw",
      patterns = {"allocation": "new|delete"})
example(rejects = "allocating_new", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline void probe() { auto *node = new node_t; }\n"))
example(accepts = "allocating_new", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """/** Constructs into storage the allocator already handed over. */
inline void probe(void *storage) { new (storage) node_t {}; }
"""))

check("sibling_namespaces", paths = UCALL_CPP_SOURCES, view = "raw", unless = ["comment", "alias"], patterns = {
    "sibling": r"(ashvardanian::(smashtable|forkunion|stringzilla)|unum::(usearch|ustore))::",
    "comment": r"^\s*(\*|//|/\*)",
    "alias": r"namespace [a-z_]+ = (ashvardanian::(smashtable|forkunion|stringzilla)|unum::(usearch|ustore))(::[a-z_]+)*;",
}, message = "{path} spells a sibling namespace at a use site - declare an alias and use st::, fu:: or sz:: instead:")
example(rejects = "sibling_namespaces", path = "include/ucall/probe.hpp",
        text = source_file("include/ucall/probe.hpp", "inline void probe() { ashvardanian::forkunion::spin_mutex_t mutex; }\n"))
example(accepts = "sibling_namespaces", path = "include/ucall/probe.hpp", text = source_file("include/ucall/probe.hpp", """namespace fu = ashvardanian::forkunion;
inline void probe() { fu::fair_mutex_t mutex; }
"""))

check("layout_asserts_absent", paths = ["rust/*.rs", "mojo/*.mojo", "golang/*.go"], view = "raw", patterns = {
    "probe": r"(size_of::<|size_of\[|offset_of!|unsafe\.(Sizeof|Offsetof)|@sizeOf|@offsetOf|MemoryLayout<|Marshal\.(SizeOf|OffsetOf))",
    "assertion": "assert|==",
}, message = "{path} asserts a struct's layout; tests never restate what the compiler already pins,\n" +
             "            and mirrors are checked field by field in review:")
example(rejects = "layout_asserts_absent", path = "rust/probe.rs", text = source_file("rust/probe.rs", """#[repr(C)]
struct Probe {
    value: u32,
}

#[test]
fn probe_layout() {
    assert_eq!(core::mem::offset_of!(Probe, value), 0);
}
"""))
example(accepts = "layout_asserts_absent", path = "rust/probe.rs", text = source_file("rust/probe.rs", """fn probe_stride(count: usize) -> usize {
    count * core::mem::size_of::<u64>()
}
"""))

def _new_mutexes(c):
    path = c.path()
    # A binding source outside the tests is left to the binding lock check.
    if not re.search("[Tt]est", path) and (path.startswith("python/") or path.startswith("cpp/")):
        return []
    keys = ["lock"] if c.hits("fair", scope = "file") else ["lock", "include"]
    commented = path.endswith((".c", ".h", ".hpp", ".cpp", ".cc", ".cu", ".cuh", ".hip"))
    hits = [hit for hit in c.hits(keys) if commented or not c.has("comment", hit.line)]
    if not hits:
        return []
    return [c.deny(hits, "%s adds a lock other than fu::fair_mutex_t from <forkunion/locks.hpp>; ask first, or protect\n" % path +
                         "            the state by ownership, an atomic protocol or fu::fair_mutex_t:")]

# The code view blanks comments in C-family files, and is the raw text elsewhere, where comment lines drop out.
check("new_mutexes", _new_mutexes, view = "code", unless = ["fair", "comment"],
      paths = within(["include", "src", "cpp", "c", "python"], [".h", ".hpp", ".c", ".cpp", ".cc", ".cxx", ".cu", ".cuh", ".hip", ".m", ".mm"]), patterns = {
    "lock": r"\bstd::(recursive_|timed_|recursive_timed_|shared_|shared_timed_)?mutex\b|#\s*include\s*<shared_mutex>|\bfu::spin_mutex_t\b|" +
            r"\bspin_shared_mutex|\bos_unfair_lock|\bpthread_mutex|\bPyMutex",
    "include": r"#\s*include\s*<mutex>",
    "fair": r"\bfair_mutex(_t\b|<)",
    "comment": r"^\s*(\*|/\*|//)",
})
example(rejects = "new_mutexes", path = "include/@project_include_prefix@/probe.hpp", text = source_file("include/@project_include_prefix@/probe.hpp", """inline void probe() noexcept {
    std::mutex guard;
}
"""))
example(rejects = "new_mutexes", path = "src/probe.hpp", text = source_file("src/probe.hpp", """inline void probe() noexcept {
    fu::spin_mutex_t guard;
}
"""))
example(rejects = "new_mutexes", path = "src/probe.c", text = source_file("src/probe.c", """void probe(void) {
    os_unfair_lock guard = OS_UNFAIR_LOCK_INIT;
}
"""))
example(accepts = "new_mutexes", path = "include/@project_include_prefix@/probe.hpp", text = source_file("include/@project_include_prefix@/probe.hpp", """#include <mutex>

inline void probe(fu::fair_mutex_t &guard, fu::fair_mutex<fu::standard_yield_t> &other) noexcept {
    guard.unlock();
    other.unlock();
}
"""))
example(accepts = "new_mutexes", path = "include/@project_include_prefix@/probe.hpp", text = source_file("include/@project_include_prefix@/probe.hpp", """inline int probe(int &count) noexcept {
    // One owner, not a std::mutex, keeps this count consistent.
    return ++count;
}
"""))

def _examples_complete(c):
    examples = {}
    for path in c.files("index", ["examples/*/*"]):
        examples[path.split("/")[1]] = True
    missing = []
    for example in sorted(examples.keys()):
        for required in ["README.md", "server.cpp"]:
            wanted = "examples/%s/%s" % (example, required)
            if not c.files("index", [wanted, wanted + "/*"]):
                missing.append(wanted)
    if not missing:
        return []
    return [c.deny(missing, "every example folder holds its own README.md and server.cpp; add the missing files:")]

check("examples_complete", _examples_complete, trigger = "tree")
example(rejects = "examples_complete", path = "examples/echo/README.md", text = "# Echo\n")
example(accepts = "examples_complete", path = "examples/echo/README.md", text = "# Echo\n",
        files = {"examples/echo/server.cpp": source_file("examples/echo/server.cpp", "int main() { return 0; }\n")})

def _bench_flat(c):
    nested = c.files("index", ["bench/*/*"])
    if not nested:
        return []
    return [c.deny(nested, "bench/ stays flat; name each file by its backend and role instead of nesting it:")]

check("bench_flat", _bench_flat, trigger = "tree")
example(rejects = "bench_flat", path = "bench/io/probe.cpp", text = source_file("bench/io/probe.cpp", "int main() { return 0; }\n"))
example(accepts = "bench_flat", path = "bench/probe_uring.cpp", text = source_file("bench/probe_uring.cpp", "int main() { return 0; }\n"))

def _struct_fields(text):
    """Each `typedef struct` of a C header by name, with its lines past comments and blank lines."""
    fields = {}
    name = ""
    for line in (text or "").split("\n"):
        if re.match(r"typedef struct [A-Za-z_][A-Za-z0-9_]* \{", line):
            name = line.split()[2]
            fields[name] = []
        if name != "" and not re.match(r"\s*($|//|/\*|\*)", line):
            fields[name].append(line)
        if name != "" and line.startswith("}"):
            name = ""
    return fields

def _struct_mirrors_staged(c):
    prefix = c.setting("project_include_prefix")
    changed_paths = c.changed()
    missing = []
    for header in c.changed(["c/%s/*.h" % prefix]):
        before = c.read("head", header)
        if before == None:
            continue
        previous = _struct_fields(before)
        current = _struct_fields(c.read("proposed", header))
        for name in sorted(current.keys()):
            if current[name] == previous.get(name):
                continue
            pattern = "(struct|class) %s([^A-Za-z0-9_]|$)|%s = extern struct|`%s`, laid out" % (name, name, name)
            mirrors = []
            for found in c.grep("proposed", pattern, ["*.rs", "*.mojo", "*.zig", "*.swift", "*.cs", "*.java", "*.js", "*.mjs", "*.ts", "*.wl"]):
                if not found[0] in mirrors and not found[0] in changed_paths:
                    mirrors.append(found[0])
                    missing.append("%s: %s in %s" % (header, name, found[0]))
    if not missing:
        return []
    return [c.deny(missing, "c/%s changes a struct without the bindings that lay it out by hand;\n" % prefix +
                            "            stage each of them with it, checked field by field:")]

check("struct_mirrors_staged", _struct_mirrors_staged, trigger = "tree")
example(rejects = "struct_mirrors_staged", path = "c/@project_include_prefix@/probe.h",
        head = {"c/@project_include_prefix@/probe.h": source_file("c/@project_include_prefix@/probe.h", """#include <stdint.h>

/** A probe. */
typedef struct probe_t {

    /** The first field. */
    int32_t first;

} probe_t;
"""),
                "rust/probe.rs": source_file("rust/probe.rs", "#[repr(C)]\npub struct probe_t {\n    pub first: i32,\n}\n")},
        text = source_file("c/@project_include_prefix@/probe.h", """#include <stdint.h>

/** A probe. */
typedef struct probe_t {

    /** The first field. */
    int32_t first;

    /** The second field. */
    int32_t second;

} probe_t;
"""),
        files = {"rust/probe.rs": source_file("rust/probe.rs", "#[repr(C)]\npub struct probe_t {\n    pub first: i32,\n}\n")})
example(accepts = "struct_mirrors_staged", path = "c/@project_include_prefix@/probe.h",
        head = {"c/@project_include_prefix@/probe.h": source_file("c/@project_include_prefix@/probe.h", """#include <stdint.h>

/** A probe. */
typedef struct probe_t {

    /** The first field. */
    int32_t first;

} probe_t;
"""),
                "rust/probe.rs": source_file("rust/probe.rs", "#[repr(C)]\npub struct probe_t {\n    pub first: i32,\n}\n")},
        text = source_file("c/@project_include_prefix@/probe.h", """#include <stdint.h>

/** A probe. */
typedef struct probe_t {

    /** The first field. */
    int32_t first;

    /** The second field. */
    int32_t second;

} probe_t;
"""),
        files = {"rust/probe.rs": source_file("rust/probe.rs", """#[repr(C)]
pub struct probe_t {
    pub first: i32,
    pub second: i32,
}
""")})

example(rejects = "sibling_pins_agree", path = "cmake/@project_include_prefix@_siblings.cmake", text = """@project_include_prefix@_sibling(
    forkunion FETCHCONTENT_SOURCE_DIR_FORKUNION https://github.com/ashvardanian/ForkUnion
    1111111111111111111111111111111111111111
)
""", files = {"forkunion": gitlink("2222222222222222222222222222222222222222")})
example(accepts = "sibling_pins_agree", path = "cmake/@project_include_prefix@_siblings.cmake", text = """@project_include_prefix@_sibling(
    forkunion FETCHCONTENT_SOURCE_DIR_FORKUNION https://github.com/ashvardanian/ForkUnion
    1111111111111111111111111111111111111111
)
""", files = {"forkunion": gitlink("1111111111111111111111111111111111111111")})

def _warn_comment_only_diffs(c):
    comment = r"^(#|\"\"\"|$)" if any([c.path().endswith(extension) for extension in [".py", ".pyi", ".mojo"]]) else r"^(//|/\*|\*|$)"
    changed = []
    removed = []
    added = []
    for line in c.diff() + ["@@"]:
        if line.startswith("@@"):
            # A hunk that only re-indents a line pairs it out, as `git diff --ignore-all-space` hides it.
            for text in removed:
                if text in added:
                    added.remove(text)
                else:
                    changed.append(text)
            changed += added
            removed = []
            added = []
        elif line.startswith("-"):
            removed.append("".join(line[1:].split()))
        elif line.startswith("+"):
            added.append("".join(line[1:].split()))
    if not any(changed) or any([not re.match(comment, text) for text in changed]):
        return []
    print("pre-commit: warning: %s changes only whitespace and comments; a wave never re-wraps or rewords\n" % c.path() +
          "pre-commit:             comments it does not otherwise touch")
    return []

check("warn_comment_only_diffs", _warn_comment_only_diffs, view = "raw", paths = ["*.c", "*.h", "*.hpp", "*.cpp", "*.cc", "*.rs", "*.go", "*.py", "*.mojo", "*.swift", "*.zig", "*.cs", "*.java", "*.js", "*.ts"])

# Moving includes under a guard is a code change, since a preprocessor line is code; a reworded docblock only warns.
example(accepts = "warn_comment_only_diffs", path = "include/ucall/io/polled_file_reads.hpp",
        head = source_file("include/ucall/io/polled_file_reads.hpp", """#include <cstddef> // `std::size_t`

#include <aio.h>    // `aiocb`
#include <limits.h> // `IOV_MAX`

#include "ucall/utilities/types.hpp" // `span`

namespace unum::ucall::io {

#if UCALL_OS_POSIX_

inline constexpr std::size_t vectors_limit_k = IOV_MAX;

#endif // UCALL_OS_POSIX_

} // namespace unum::ucall::io
"""),
        text = source_file("include/ucall/io/polled_file_reads.hpp", """#include <cstddef> // `std::size_t`

#include "ucall/utilities/types.hpp" // `span`

#if UCALL_OS_POSIX_

#include <aio.h>    // `aiocb`
#include <limits.h> // `IOV_MAX`

namespace unum::ucall::io {

inline constexpr std::size_t vectors_limit_k = IOV_MAX;

} // namespace unum::ucall::io

#endif // UCALL_OS_POSIX_
"""))
example(warns = "warn_comment_only_diffs", path = "include/ucall/io/polled_file_reads.hpp",
        head = source_file("include/ucall/io/polled_file_reads.hpp", "/** The longest batch one read takes. */\ninline constexpr int batch_limit_k = 16;\n"),
        text = source_file("include/ucall/io/polled_file_reads.hpp", "/** The longest batch one vectored read takes. */\ninline constexpr int batch_limit_k = 16;\n"))
example(accepts = "warn_comment_only_diffs", path = "include/@project_include_prefix@/probe.h",
        head = source_file("include/@project_include_prefix@/probe.h", "int settled(void);\n"),
        text = source_file("include/@project_include_prefix@/probe.h", "/** Settles the probe. */\nint settled(int value);\n"))
example(accepts = "warn_comment_only_diffs", path = "src/probe.cpp",
        head = source_file("src/probe.cpp", "int settled(void);\n"), text = source_file("src/probe.cpp", "\nint settled(void);\n"))

RAFT_PATHS = ["c/ucall/raft.h", "cpp/ucall/raft.hpp", "include/ucall/raft/*.hpp", "include/ucall/network/raft.hpp",
              "src_stub/raft.cpp", "test/network/raft.cpp", "verification/raft/*.pml"]

RAFT_REFUSED = "(?i)position|execut|request[ _]id|member|voter|peer|seal|applied|lane"

def _raft_vocabulary(c):
    hits = c.hits("word")
    refused = []
    for hit, line in zip(hits, without_external_names(c, [hit.line for hit in hits], [re.sub("noise_[a-z_]*", "", hit.text) for hit in hits])):
        if not hit.line in refused and re.search(RAFT_REFUSED, line):
            refused.append(hit.line)
    if not refused:
        return []
    return [c.deny(refused, "%s names a Raft concept by a refused word - say generation, propose, proposal_id, replica,\n" % c.path() +
                            "            key epoch and committed; peer stays only in the `noise_*` names:")]

check("raft_vocabulary", _raft_vocabulary, paths = RAFT_PATHS, view = "raw", patterns = {"word": RAFT_REFUSED})
example(rejects = "raft_vocabulary", path = "include/ucall/raft/probe.hpp", text = source_file("include/ucall/raft/probe.hpp", """/** Seals each datagram for its peer on their lane. */
inline int probe() { return 0; }
"""))
example(rejects = "raft_vocabulary", path = "test/network/raft.cpp", text = source_file("test/network/raft.cpp", """/** Executes a command under its request ID and answers the position a member applied. */
static int probe() { return 0; }
"""))
example(accepts = "raft_vocabulary", path = "include/ucall/raft/probe.hpp", text = source_file("include/ucall/raft/probe.hpp", """inline constexpr bool probe_k = std::is_member_object_pointer_v<int>;
"""))
example(accepts = "raft_vocabulary", path = "include/ucall/raft/probe.hpp", text = source_file("include/ucall/raft/probe.hpp", """/** Proposes a command under its proposal ID, secured for the other replica under
 *  @c noise_replica_keys, and answers its committed generation. */
inline int probe() { return 0; }
"""))

# Shared checks, on the shapes UCall's own rules stay quiet on.

example(rejects = "region_note_above_pragma", path = "include/ucall/probe.h", text = source_file("include/ucall/probe.h", """#if PROBE_TARGET_RELAXED
#if defined(UCALL_PROBE_ENABLED)
#pragma clang attribute push(__attribute__((target("relaxed-simd"))), apply_to = function)
#endif

/*  The relaxed dot product forms pairwise products of signed and 7-bit bytes. */
int probe(void);

#endif // PROBE_TARGET_RELAXED
"""))
example(accepts = "region_note_above_pragma", path = "include/ucall/probe.h", text = source_file("include/ucall/probe.h", """/*  Debugging and testing. */
#if !defined(PROBE_DEBUG)
#define PROBE_DEBUG 0
#define PROBE_TRACE 0
#endif

#if PROBE_TARGET_EMSCRIPTEN
#include <emscripten.h>

/*  The probes trip strict-prototype warnings, silenced for this block alone. */
#if defined(UCALL_PROBE_ENABLED)
#pragma clang diagnostic push
#endif

/*  Loads: plain and acquire. */

int probe(void);
#endif // PROBE_TARGET_EMSCRIPTEN
"""))
example(rejects = "file_scope_comments_use_blocks", path = "include/ucall/probe.h", text = source_file("include/ucall/probe.h", """// EM_JS expands to an empty-parameter-list declaration, tripping -Wstrict-prototypes.
#if defined(UCALL_PROBE_ENABLED)
#pragma clang diagnostic push
#endif
"""))
example(accepts = "file_scope_comments_use_blocks", path = "include/ucall/probe.h", text = source_file("include/ucall/probe.h", """/*  EM_JS expands to an empty-parameter-list declaration, which trips -Wstrict-prototypes under
 *  Clang. */
#if defined(UCALL_PROBE_ENABLED)
#pragma clang diagnostic push
#endif

namespace @project_namespace@ {

static inline int probe(void) {
    // A note inside a body stays a line comment.
    return 0;
}

} // namespace @project_namespace@
"""))
example(accepts = "file_scope_comments_use_blocks", path = "include/ucall/probe.h", text = source_file("include/ucall/probe.h", """/** True when the compiler supports multi-argument subscripts. */
#if defined(__cpp_multidimensional_subscript)
#define PROBE_SUBSCRIPT_ 1
#else
#define PROBE_SUBSCRIPT_ 0
#endif

/* Silences a warning that the macros below would otherwise trigger under Clang. */
#if defined(UCALL_PROBE_ENABLED)
#pragma clang diagnostic push
#define PROBE_FIRST_ 1
#endif
"""))
example(rejects = "library_arch_flags_unnamed", path = "include/@project_include_prefix@/probe.hpp",
        text = source_file("include/@project_include_prefix@/probe.hpp", "inline static constexpr bool compiled_k = NUMKONG_ARCH_CUDA_AMPERE_;\n"))
example(accepts = "library_arch_flags_unnamed", path = "include/@project_include_prefix@/probe.hpp", text = source_file("include/@project_include_prefix@/probe.hpp", """#if NUMKONG_TARGET_HASWELL
inline static constexpr bool compiled_k = true;
#endif
"""))
example(rejects = "library_gpu_targets_unset", path = "CMakeLists.txt", text = "target_compile_definitions(probe PRIVATE NUMKONG_TARGET_CDNA3=1)\n")
example(accepts = "library_gpu_targets_unset", path = "CMakeLists.txt",
        text = "target_compile_definitions(probe PRIVATE NUMKONG_TARGET_ROCM=0 STRINGZILLA_TARGET_ROCM=0)\n")
example(rejects = "cmake_string_surgery", path = "CMakeLists.txt", text = "string(REPLACE \"a\" \"b\" probe_name_ \"${probe_source_}\")\n")
example(accepts = "cmake_string_surgery", path = "CMakeLists.txt", text = "ucall_network_case(probe ON automatic)\n")
example(rejects = "identifier_words", path = "include/@project_include_prefix@/probe.hpp",
        text = source_file("include/@project_include_prefix@/probe.hpp", "inline int lend_log(int sink) noexcept { return sink; }\n"))
example(rejects = "identifier_words", path = "rust/probe.rs",
        text = source_file("rust/probe.rs", "fn borrowed_descriptor(descriptor: i32) -> i32 { descriptor }\n"))
example(accepts = "identifier_words", path = "rust/probe.rs", text = source_file("rust/probe.rs", """use std::borrow::Cow;

// The borrow checker orders setup before serving.
fn probe(bytes: &[u8]) -> Cow<'_, [u8]> { Cow::Borrowed(bytes) }
"""))
example(rejects = "identifier_words", path = "golang/probe.go", text = source_file("golang/probe.go", """package probe

func probe(lentDevices []int32) int { return len(lentDevices) }
"""))
example(rejects = "identifier_words", path = "python/probe.py", text = source_file("python/probe.py", """
def tape_lend(tape):
    return tape
"""))
example(accepts = "identifier_words", path = "python/probe.py", text = source_file("python/probe.py", '''
def probe(tape):
    """Reads a tape
    the caller lent."""
    # Nothing here is borrowed.
    return tape, "lent"
'''))

def _release_files(version, edits = {}):
    """The version sites a release stamps, each at `version`, with `edits` replacing whole files."""
    major, minor, patch = version.split("-")[0].split(".")
    files = {
        "VERSION": version + "\n",
        "Cargo.toml": "[package]\nname = \"ucall\"\nversion = \"%s\"\n" % version,
        "pixi.toml": "[workspace]\nversion = \"%s\"\n\n[package]\nversion = \"%s\"\n" % (version, version),
        "mojo/pixi.toml": "[package]\nversion = \"%s\"\n" % version,
        "c/ucall/types.h": "#define UCALL_VERSION_MAJOR %s\n#define UCALL_VERSION_MINOR %s\n#define UCALL_VERSION_PATCH %s\n" % (major, minor, patch),
    }
    files.update(edits)
    return files

example(accepts = "message_release", message = "Release: v1.1.0-rc.2\n", files = _release_files("1.1.0-rc.2"))
example(rejects = "message_release", message = "Release: v1.1.0-rc.2\n",
        files = _release_files("1.1.0-rc.2", {"Cargo.toml": "[package]\nname = \"ucall\"\nversion = \"1.1.0-rc.1\"\n"}))
example(rejects = "message_release", message = "Release: v1.1.0-rc.2\n",
        files = _release_files("1.1.0-rc.2", {"pixi.toml": "[workspace]\nversion = \"1.1.0-rc.2\"\n\n[package]\nversion = \"1.1.0-rc.1\"\n"}))
example(rejects = "message_release", message = "Release: v1.1.0\n",
        files = _release_files("1.1.0", {"c/ucall/types.h": "#define UCALL_VERSION_MAJOR 1\n#define UCALL_VERSION_MINOR 0\n#define UCALL_VERSION_PATCH 0\n"}))
example(rejects = "message_subject", message = "Make: Bump the version\n", files = _release_files("1.1.0"))

# endregion UCall Rules
