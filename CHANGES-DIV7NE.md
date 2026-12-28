# Changes in the DIV7NE community build

Based on sai2fast/zword at commit 9c99967111a889da95b594ac0f092c4118b0bfb3 (0.2.6 plus one commit).

Includes the open upstream pull requests 134, 140 and 143 by SamHoque and 169 by bitranox, some of them extended. Pull requests 198, 199, 200 and 201 by DIV7NE offer part of the other changes to the original project.

New files:

- `src/jump_table_ranges.rs`
- `src/readable.rs`
- `src/readable_floats.rs`

Modified files:

- `README.md`
- `docs/agent-workflow.md`
- `docs/architecture.md`
- `docs/cli-reference.md`
- `docs/pseudocode-semantics.md`
- `skills/zword/references/tools.md`
- `src/analysis.rs`
- `src/annotations.rs`
- `src/bin/zword-mcp.rs`
- `src/bin/zword_mcp/search.rs`
- `src/decomp_store.rs`
- `src/decompile/callees.rs`
- `src/decompile/emit_text.rs`
- `src/decompile/literals.rs`
- `src/decompile/literals_tests.rs`
- `src/decompile/pe_catch.rs`
- `src/decompile/switch.rs`
- `src/decompile/switch_tests.rs`
- `src/image.rs`
- `src/image/input.rs`
- `src/image/pe_eh.rs`
- `src/image/pe_eh/fh3.rs`
- `src/image/pe_eh/handler_fixtures.rs`
- `src/image/pe_eh/handler_flow.rs`
- `src/image/pe_eh/handler_kind.rs`
- `src/image/pe_eh/kinds.rs`
- `src/image/pe_eh/sparse_tests.rs`
- `src/jump_table.rs`
- `src/jump_table_general.rs`
- `src/jump_table_unguarded.rs`
- `src/lib.rs`
- `src/libsig.rs`
- `src/libsig/matcher.rs`
- `src/main.rs`
- `src/onecall.rs`
- `src/quick_refs.rs`
- `src/references.rs`
- `src/search.rs`
- `src/search/scan.rs`
- `src/store.rs`
- `src/sweep.rs`
- `src/sweep/complete.rs`
- `tests/annotations.rs`
- `tests/gba.rs`
- `tests/onecall.rs`
- `tests/search.rs`
