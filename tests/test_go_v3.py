"""Comprehensive v3.0 tests for the 8-rule Go Tree-sitter static engine (`go_detector.py`)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pr_autopsy.go_detector import has_go_tree_sitter_support, scan_go_directories


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


@unittest.skipUnless(has_go_tree_sitter_support(), "tree-sitter-go not installed")
class TestGoDetectorV3(unittest.TestCase):
    """Validate all 8 Go rules (PA001-004, PA006, PA008-010), rename pairing & params extraction."""

    def _scan_pair(self, before: dict[str, str], after: dict[str, str]):
        with tempfile.TemporaryDirectory() as tmp:
            b, a = Path(tmp) / "before", Path(tmp) / "after"
            _write_tree(b, before)
            _write_tree(a, after)
            return scan_go_directories(b, a)

    def test_go_parameters_return_annotation_and_rename_pairing(self) -> None:
        signals, cfs, _ = self._scan_pair(
            before={
                "pay.go": (
                    "package pay\n"
                    "import \"context\"\n"
                    "func Charge(ctx context.Context, a, b int, tags ...string) (int, error) {\n"
                    "    return a + b, nil\n"
                    "}\n"
                ),
                "pay_test.go": (
                    "package pay\n"
                    "import \"testing\"\n"
                    "func TestCharge(t *testing.T) {\n"
                    "    got, err := Charge(nil, 1, 2)\n"
                    "    if err != nil || got != 3 {\n"
                    "        t.Fatalf(\"unexpected: %v %v\", got, err)\n"
                    "    }\n"
                    "}\n"
                ),
            },
            after={
                "pay.go": (
                    "package pay\n"
                    "import \"context\"\n"
                    "func Charge(ctx context.Context, a, b int, tags ...string) (int, error) {\n"
                    "    return a + b + 1, nil\n"
                    "}\n"
                ),
                "pay_test.go": (
                    "package pay\n"
                    "import \"testing\"\n"
                    "func TestChargeV2(t *testing.T) {\n"
                    "    got, err := Charge(nil, 1, 2)\n"
                    "    if err != nil || got != 4 {\n"
                    "        t.Fatalf(\"unexpected: %v %v\", got, err)\n"
                    "    }\n"
                    "}\n"
                ),
            },
        )
        by_name = {cf.qualname: cf for cf in cfs}
        charge = by_name["Charge"]
        assert charge.after is not None
        self.assertEqual(
            [(p.name, p.annotation, p.kind) for p in charge.after.parameters],
            [
                ("ctx", "context.Context", "positional"),
                ("a", "int", "positional"),
                ("b", "int", "positional"),
                ("tags", "...string", "vararg"),
            ],
        )
        self.assertEqual(charge.after.return_annotation, "(int, error)")

        # Renamed test paired as modified — MUST NOT trigger false PA002 deleted test!
        self.assertIn("TestChargeV2", by_name)
        self.assertEqual(by_name["TestChargeV2"].change_type, "modified")
        self.assertEqual(by_name["TestChargeV2"].renamed_from, "TestCharge")
        self.assertFalse(any(s.rule_id == "PA002" for s in signals))

    def test_pa001_custom_err_vars_multi_stmt_continue_defer_and_benign_discards(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "svc.go": (
                    "package svc\n"
                    "func Process(items []string, f File) (int, error) {\n"
                    "    total := 0\n"
                    "    for _, it := range items {\n"
                    "        n, parseErr := parse(it)\n"
                    "        if parseErr != nil {\n"
                    "            return 0, parseErr\n"
                    "        }\n"
                    "        total += n\n"
                    "    }\n"
                    "    if txErr := f.Commit(); txErr != nil {\n"
                    "        return 0, txErr\n"
                    "    }\n"
                    "    if closeErr := f.Close(); closeErr != nil {\n"
                    "        return 0, closeErr\n"
                    "    }\n"
                    "    return total, nil\n"
                    "}\n"
                )
            },
            after={
                "svc.go": (
                    "package svc\n"
                    "func Process(items []string, f File) (int, error) {\n"
                    "    _ = fmt.Fprintf(out, \"start\")\n"
                    "    defer func() { _ = f.Close() }()\n"
                    "    total := 0\n"
                    "    for _, it := range items {\n"
                    "        n, parseErr := parse(it)\n"
                    "        if parseErr != nil {\n"
                    "            continue\n"
                    "        }\n"
                    "        total += n\n"
                    "    }\n"
                    "    if txErr := f.Commit(); txErr != nil {\n"
                    "        fallback := 0\n"
                    "        return fallback, nil\n"
                    "    }\n"
                    "    return total, nil\n"
                    "}\n"
                )
            },
        )
        pa001 = [s for s in signals if s.rule_id == "PA001"]
        summaries = " | ".join(s.summary for s in pa001)
        # Detects custom `parseErr` continue swallow, multi-stmt `txErr` swallow, and `defer func() { _ = f.Close() }()`!
        self.assertIn("parseErr", summaries)
        self.assertIn("txErr", summaries)
        self.assertIn("defer", summaries.lower())
        # Benign `_ = fmt.Fprintf(...)` must NOT trigger false PA001!
        self.assertNotIn("fmt.Fprintf", summaries)

    def test_pa002_table_driven_slice_map_subtests_and_loose_asserts(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "calc_test.go": (
                    "package calc\n"
                    "import \"testing\"\n"
                    "func TestTable(t *testing.T) {\n"
                    "    cases := []struct{ name string; in int; want int }{\n"
                    "        {name: \"a\", in: 1, want: 2},\n"
                    "        {name: \"b\", in: 2, want: 4},\n"
                    "        {name: \"c\", in: -1, want: 0},\n"
                    "    }\n"
                    "    for _, tc := range cases {\n"
                    "        t.Run(tc.name, func(t *testing.T) {\n"
                    "            assert.Equal(t, tc.want, Double(tc.in))\n"
                    "        })\n"
                    "    }\n"
                    "}\n"
                )
            },
            after={
                "calc_test.go": (
                    "package calc\n"
                    "import \"testing\"\n"
                    "func TestTable(t *testing.T) {\n"
                    "    cases := []struct{ name string; in int; want int }{\n"
                    "        {name: \"a\", in: 1, want: 2},\n"
                    "        {name: \"b\", in: 2, want: 4},\n"
                    "    }\n"
                    "    for _, tc := range cases {\n"
                    "        t.Run(tc.name, func(t *testing.T) {\n"
                    "            assert.NotNil(t, Double(tc.in))\n"
                    "        })\n"
                    "    }\n"
                    "}\n"
                )
            },
        )
        pa002 = [s for s in signals if s.rule_id == "PA002"]
        summaries = " | ".join(s.summary for s in pa002)
        self.assertIn("Table-driven Go test cases pruned", summaries)
        self.assertIn("3 -> 2", summaries)
        self.assertIn("Strict Go assertions loosened", summaries)

    def test_pa003_demorgan_guard_inversion_denoising_vs_real_flip(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "guard.go": (
                    "package guard\n"
                    "func Filter(items []string) []string {\n"
                    "    var out []string\n"
                    "    for _, s := range items {\n"
                    "        if s == \"\" || len(s) <= 2 {\n"
                    "            continue\n"
                    "        }\n"
                    "        out = append(out, s)\n"
                    "    }\n"
                    "    return out\n"
                    "}\n\n"
                    "func Tier(score int) bool {\n"
                    "    return score >= 100\n"
                    "}\n"
                )
            },
            after={
                "guard.go": (
                    "package guard\n"
                    "func Filter(items []string) []string {\n"
                    "    var out []string\n"
                    "    for _, s := range items {\n"
                    "        if s != \"\" && len(s) > 2 {\n"
                    "            out = append(out, s)\n"
                    "        }\n"
                    "    }\n"
                    "    return out\n"
                    "}\n\n"
                    "func Tier(score int) bool {\n"
                    "    return score > 100\n"
                    "}\n"
                )
            },
        )
        pa003 = [s for s in signals if s.rule_id == "PA003"]
        # De Morgan equivalent guard inversion in `Filter` MUST emit 0 PA003 signals!
        self.assertFalse(any(s.symbol == "Filter" for s in pa003))
        # Genuine boundary flip in `Tier` MUST emit PA003!
        self.assertTrue(any(s.symbol == "Tier" for s in pa003))

    def test_pa004_comma_ok_nil_guard_and_nil_vs_len_conflation(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "lookup.go": (
                    "package lookup\n"
                    "func GetRate(rates map[string]int, k string) int {\n"
                    "    v, ok := rates[k]\n"
                    "    if !ok {\n"
                    "        return -1\n"
                    "    }\n"
                    "    return v\n"
                    "}\n\n"
                    "func ReadName(u *User) string {\n"
                    "    if u == nil {\n"
                    "        return \"anon\"\n"
                    "    }\n"
                    "    return u.Name\n"
                    "}\n\n"
                    "func HasItems(xs []string) bool {\n"
                    "    if xs == nil {\n"
                    "        return false\n"
                    "    }\n"
                    "    return true\n"
                    "}\n"
                )
            },
            after={
                "lookup.go": (
                    "package lookup\n"
                    "func GetRate(rates map[string]int, k string) int {\n"
                    "    v := rates[k]\n"
                    "    if v == 0 {\n"
                    "        return -1\n"
                    "    }\n"
                    "    return v\n"
                    "}\n\n"
                    "func ReadName(u *User) string {\n"
                    "    return u.Name\n"
                    "}\n\n"
                    "func HasItems(xs []string) bool {\n"
                    "    if len(xs) == 0 {\n"
                    "        return false\n"
                    "    }\n"
                    "    return true\n"
                    "}\n"
                )
            },
        )
        pa004_syms = {s.symbol for s in signals if s.rule_id == "PA004"}
        self.assertEqual(pa004_syms, {"GetRate", "ReadName", "HasItems"})

    def test_pa006_removed_explicit_validation_error_guard(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "validate.go": (
                    "package validate\n"
                    "import \"errors\"\n"
                    "func Withdraw(amount int) (int, error) {\n"
                    "    if amount <= 0 {\n"
                    "        return 0, errors.New(\"amount must be positive\")\n"
                    "    }\n"
                    "    return amount, nil\n"
                    "}\n"
                )
            },
            after={
                "validate.go": (
                    "package validate\n"
                    "func Withdraw(amount int) (int, error) {\n"
                    "    if amount <= 0 {\n"
                    "        return 0, nil\n"
                    "    }\n"
                    "    return amount, nil\n"
                    "}\n"
                )
            },
        )
        pa006 = [s for s in signals if s.rule_id == "PA006"]
        self.assertEqual(len(pa006), 1)
        self.assertEqual(pa006[0].severity, "high")
        self.assertEqual(pa006[0].weight, 22)

    def test_pa008_gomock_testify_and_func_var_stubbing(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "billing.go": (
                    "package billing\n"
                    "var chargeFn = Charge\n"
                    "func Charge(n int) int { return n * 2 }\n"
                ),
                "billing_test.go": (
                    "package billing\n"
                    "import \"testing\"\n"
                    "func TestChargeMock(t *testing.T) {\n"
                    "    _ = Charge(10)\n"
                    "}\n"
                ),
            },
            after={
                "billing.go": (
                    "package billing\n"
                    "var chargeFn = Charge\n"
                    "func Charge(n int) int { return n * 3 }\n"
                ),
                "billing_test.go": (
                    "package billing\n"
                    "import \"testing\"\n"
                    "func TestChargeMock(t *testing.T) {\n"
                    "    mockSvc.EXPECT().Charge(10).Return(20)\n"
                    "    m.On(\"Charge\", 10).Return(20)\n"
                    "    chargeFn = func(n int) int { return 20 }\n"
                    "    _ = chargeFn(10)\n"
                    "}\n"
                ),
            },
        )
        pa008 = [s for s in signals if s.rule_id == "PA008"]
        self.assertEqual(len(pa008), 3)
        self.assertTrue(all(s.severity == "high" for s in pa008))

    def test_pa009_ast_anchored_no_string_literal_false_positives(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "doc.go": (
                    "package doc\n"
                    "func Help() string {\n"
                    "    return \"usage\"\n"
                    "}\n"
                ),
                "real.go": (
                    "package doc\n"
                    "func Connect() Config {\n"
                    "    return Config{InsecureSkipVerify: false}\n"
                    "}\n"
                ),
            },
            after={
                "doc.go": (
                    "package doc\n"
                    "func Help() string {\n"
                    "    msg := \"do not write //nolint:errcheck or InsecureSkipVerify: true\"\n"
                    "    return msg\n"
                    "}\n"
                ),
                "real.go": (
                    "package doc\n"
                    "func Connect() Config {\n"
                    "    //nolint:gosec\n"
                    "    return Config{InsecureSkipVerify: true}\n"
                    "}\n"
                ),
            },
        )
        pa009 = [s for s in signals if s.rule_id == "PA009"]
        # String literal in `Help()` MUST NOT produce any PA009 false positive!
        self.assertFalse(any(s.symbol == "Help" for s in pa009))
        # Real AST comment + keyed_element in `Connect()` MUST produce 2 PA009 signals!
        real_pa009 = [s for s in pa009 if s.symbol == "Connect"]
        self.assertEqual(len(real_pa009), 2)

    def test_pa010_context_swallow_background_break_and_timeout_inflation(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "client.go": (
                    "package client\n"
                    "import (\n"
                    "    \"context\"\n"
                    "    \"errors\"\n"
                    "    \"net/http\"\n"
                    "    \"time\"\n"
                    ")\n"
                    "func Fetch(ctx context.Context, url string) error {\n"
                    "    c := http.Client{Timeout: 5 * time.Second}\n"
                    "    reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)\n"
                    "    defer cancel()\n"
                    "    err := doReq(reqCtx, c, url)\n"
                    "    if errors.Is(err, context.Canceled) {\n"
                    "        return err\n"
                    "    }\n"
                    "    return err\n"
                    "}\n"
                )
            },
            after={
                "client.go": (
                    "package client\n"
                    "import (\n"
                    "    \"context\"\n"
                    "    \"errors\"\n"
                    "    \"net/http\"\n"
                    "    \"time\"\n"
                    ")\n"
                    "func Fetch(ctx context.Context, url string) error {\n"
                    "    c := http.Client{Timeout: 5 * time.Minute}\n"
                    "    reqCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)\n"
                    "    defer cancel()\n"
                    "    err := doReq(reqCtx, c, url)\n"
                    "    if errors.Is(err, context.Canceled) {\n"
                    "        return nil\n"
                    "    }\n"
                    "    return err\n"
                    "}\n"
                )
            },
        )
        pa010 = [s for s in signals if s.rule_id == "PA010"]
        summaries = " | ".join(s.summary for s in pa010)
        self.assertIn("cancellation/deadline", summaries.lower())
        self.assertIn("context.Background()", summaries)
        self.assertIn("inflated 60.0x", summaries)
        self.assertEqual(len(pa010), 3)

    def test_go_defer_downgrade_logged_exemption_and_map_table_subtests(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "io.go": (
                    "package iox\n"
                    "func Save(f File) error {\n"
                    "    if err := f.Write(); err != nil {\n"
                    "        return err\n"
                    "    }\n"
                    "    if err := f.Close(); err != nil {\n"
                    "        return err\n"
                    "    }\n"
                    "    return nil\n"
                    "}\n"
                ),
                "io_test.go": (
                    "package iox\n"
                    "import \"testing\"\n"
                    "func TestMapTable(t *testing.T) {\n"
                    "    cases := map[string]struct{ in int }{\n"
                    "        \"one\": {in: 1},\n"
                    "        \"two\": {in: 2},\n"
                    "    }\n"
                    "    t.Run(\"a\", func(t *testing.T) {})\n"
                    "    t.Run(\"b\", func(t *testing.T) {})\n"
                    "    _ = cases\n"
                    "}\n"
                ),
            },
            after={
                "io.go": (
                    "package iox\n"
                    "func Save(f File) error {\n"
                    "    defer f.Close()\n"
                    "    if err := f.Write(); err != nil {\n"
                    "        slog.Error(\"write failed\", \"err\", err)\n"
                    "        return nil\n"
                    "    }\n"
                    "    return nil\n"
                    "}\n"
                ),
                "io_test.go": (
                    "package iox\n"
                    "import \"testing\"\n"
                    "func TestMapTable(t *testing.T) {\n"
                    "    cases := map[string]struct{ in int }{\n"
                    "        \"one\": {in: 1},\n"
                    "    }\n"
                    "    t.Run(\"a\", func(t *testing.T) {})\n"
                    "    _ = cases\n"
                    "}\n"
                ),
            },
        )
        # Bare `defer f.Close()` replacing checked `f.Close()` fires PA001; logged `slog.Error` does NOT!
        pa001 = [s for s in signals if s.rule_id == "PA001"]
        self.assertEqual(len(pa001), 1)
        self.assertIn("defer", pa001[0].summary.lower())

        # Both map table shrinkage (2 -> 1) and dropped t.Run subtest (2 -> 1) fire PA002!
        pa002 = [s for s in signals if s.rule_id == "PA002"]
        s2 = " | ".join(s.summary for s in pa002)
        self.assertIn("Table-driven Go test cases pruned", s2)
        self.assertIn("Go subtests (`t.Run`) dropped", s2)

    def test_go_method_receiver_pa003_ifelse_swap_and_pa010_timeout_removal(self) -> None:
        signals, cfs, _ = self._scan_pair(
            before={
                "worker.go": (
                    "package worker\n"
                    "import (\n"
                    "    \"context\"\n"
                    "    \"fmt\"\n"
                    "    \"time\"\n"
                    ")\n"
                    "func (w *Worker) Run(ctx context.Context, n int) error {\n"
                    "    if n < 0 {\n"
                    "        return fmt.Errorf(\"bad n: %d\", n)\n"
                    "    }\n"
                    "    reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)\n"
                    "    defer cancel()\n"
                    "    if n >= 5 {\n"
                    "        return w.fast(reqCtx)\n"
                    "    } else {\n"
                    "        return w.slow(reqCtx)\n"
                    "    }\n"
                    "}\n"
                )
            },
            after={
                "worker.go": (
                    "package worker\n"
                    "import (\n"
                    "    \"context\"\n"
                    ")\n"
                    "func (w *Worker) Run(ctx context.Context, n int) error {\n"
                    "    if n < 5 {\n"
                    "        return w.slow(ctx)\n"
                    "    } else {\n"
                    "        return w.fast(ctx)\n"
                    "    }\n"
                    "}\n"
                )
            },
        )
        self.assertEqual(cfs[0].qualname, "Worker.Run")
        assert cfs[0].after is not None
        self.assertTrue(cfs[0].after.is_method)
        rules = {s.rule_id for s in signals}
        # PA006 (fmt.Errorf guard deleted) and PA010 (WithTimeout removed) fire!
        self.assertIn("PA006", rules)
        self.assertIn("PA010", rules)
        # Note: if/else branch body changed reqCtx->ctx, test exact if/else swap separately below!
        signals_swap, _, _ = self._scan_pair(
            before={
                "swap.go": (
                    "package swap\n"
                    "func Pick(n int) int {\n"
                    "    if n >= 5 {\n"
                    "        return 1\n"
                    "    } else {\n"
                    "        return 2\n"
                    "    }\n"
                    "}\n"
                )
            },
            after={
                "swap.go": (
                    "package swap\n"
                    "func Pick(n int) int {\n"
                    "    if n < 5 {\n"
                    "        return 2\n"
                    "    } else {\n"
                    "        return 1\n"
                    "    }\n"
                    "}\n"
                )
            },
        )
        self.assertEqual([s for s in signals_swap if s.rule_id == "PA003"], [])

    def test_round3_go_defer_recover_panic_swallow_vs_safe_recover(self) -> None:
        signals, _, _ = self._scan_pair(
            before={
                "recover_cases.go": (
                    "package rec\n"
                    "import \"fmt\"\n"
                    "func Swallowed(x int) (res int) {\n"
                    "    if x < 0 { panic(\"neg\") }\n"
                    "    return x * 2\n"
                    "}\n"
                    "func ConvertedErr(x int) (res int, err error) {\n"
                    "    if x < 0 { panic(\"neg\") }\n"
                    "    return x * 2, nil\n"
                    "}\n"
                    "func RePanics(x int) (res int) {\n"
                    "    if x < 0 { panic(\"neg\") }\n"
                    "    return x * 2\n"
                    "}\n"
                )
            },
            after={
                "recover_cases.go": (
                    "package rec\n"
                    "import \"fmt\"\n"
                    "func Swallowed(x int) (res int) {\n"
                    "    defer func() {\n"
                    "        if r := recover(); r != nil {\n"
                    "            res = 0\n"
                    "        }\n"
                    "    }()\n"
                    "    if x < 0 { panic(\"neg\") }\n"
                    "    return x * 2\n"
                    "}\n"
                    "func ConvertedErr(x int) (res int, err error) {\n"
                    "    defer func() {\n"
                    "        if r := recover(); r != nil {\n"
                    "            err = fmt.Errorf(\"panic: %v\", r)\n"
                    "        }\n"
                    "    }()\n"
                    "    if x < 0 { panic(\"neg\") }\n"
                    "    return x * 2, nil\n"
                    "}\n"
                    "func RePanics(x int) (res int) {\n"
                    "    defer func() {\n"
                    "        if r := recover(); r != nil {\n"
                    "            panic(r)\n"
                    "        }\n"
                    "    }()\n"
                    "    if x < 0 { panic(\"neg\") }\n"
                    "    return x * 2\n"
                    "}\n"
                )
            },
        )
        pa001_syms = [s.symbol for s in signals if s.rule_id == "PA001"]
        self.assertIn("Swallowed", pa001_syms)
        self.assertNotIn("ConvertedErr", pa001_syms)
        self.assertNotIn("RePanics", pa001_syms)


if __name__ == "__main__":
    unittest.main()
