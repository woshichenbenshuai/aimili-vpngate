"""Run the embedded dashboard script offline with a minimal in-memory DOM."""

import json
import re
import shutil
import subprocess
import unittest

from node_stability import record_sample, summary
from vpngate_manager import INDEX_HTML


NODE = shutil.which("node")
MARKUP, SCRIPT = INDEX_HTML.split("<script>", 1)
SCRIPT = SCRIPT.split("</script>", 1)[0]


class DashboardTests(unittest.TestCase):
    def run_dashboard(self, test):
        if not NODE:
            self.skipTest("Dashboard JavaScript tests require Node.js")
        ids = re.findall(r'\bid="([^"]+)"', MARKUP)
        setup = "const ids = " + json.dumps(ids) + ";\n" + """
            const assert = require("assert").strict;
            const elements = new Map(ids.map(id => [id, {
                value: "", dataset: {}, style: {}, addEventListener() {}, querySelector() {return {};}
            }]));
            const document = {getElementById: id => elements.get(id), addEventListener() {}};
            // Keep automatic loading and polling idle. Tests supply the data directly.
            let fetch = () => new Promise(() => {});
            const setInterval = () => 0;
        """
        run = "\n(async () => {\n" + test + """
            console.log("done");
        })().catch(err => {console.error(err); process.exitCode = 1;});
        """
        result = subprocess.run([NODE, "-"], input=setup + SCRIPT + run,
                                capture_output=True, encoding="utf-8", timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("done", result.stdout)

    def test_filter_and_column_are_visible(self):
        self.assertIn('<option value="reachable">仅看连通出口（去重）</option>', MARKUP)
        self.assertIn("近 24 小时检测成功率", MARKUP)
        self.assertNotIn("在线率", INDEX_HTML)

    def test_reachable_filter_deduplicates_matching_exits_before_pagination(self):
        self.run_dashboard("""
            const base = {ready: true, reachable: true, exit_ip: "203.0.113.1", country: "日本"};
            nodes = [
                {...base, id: "failed", reachable: false, active: true},
                {...base, id: "first", transport: "proxy"},
                {...base, id: "second", transport: "openvpn", source: "other"},
                {...base, id: "other", exit_ip: "203.0.113.2", country: "德国"},
                {...base, id: "unknown", exit_ip: "203.0.113.3", reachable: undefined},
                {...base, id: "invalid", exit_ip: "203.0.113.4", reachable: "false"},
                {...base, id: "missing", exit_ip: ""}
            ];
            const idsShown = () => getFilteredNodes().map(n => n.id);
            pageSize = 1;
            currentPage = 2;
            $("pool_filter").value = "reachable";
            $("pool_filter").onchange();
            assert.deepEqual(idsShown(), ["first", "other"]);
            assert.equal(currentPageNodes[0].id, "first");
            assert.equal($("total_pages_val").textContent, 2);
            $("btn_next_page").onclick();
            assert.equal(currentPageNodes[0].id, "other");
            $("country_filter").value = "日本";
            $("search").value = "second";
            assert.deepEqual(idsShown(), ["second"]);
            $("search").value = "";
            $("transport_filter").value = "openvpn";
            assert.deepEqual(idsShown(), ["second"]);
            $("transport_filter").value = "";
            $("pool_filter").value = "verified";
            assert.deepEqual(idsShown(), ["failed", "unknown", "invalid"]);
        """)

    def test_real_summary_and_distinct_empty_failed_and_unverified_states(self):
        node = {}
        for i, (ok, ms) in enumerate([(True, 31), (False, 500), (True, 50)]):
            node["stability_samples"] = record_sample(node, i, ok=ok, latency_ms=ms, dropped=not ok)
        data = "const sample = " + json.dumps(summary(node, 2)) + ";\n"
        self.run_dashboard(data + """
            const rowText = () => $("rows").innerHTML.replace(/<[^>]+>/g, "");
            nodes = [{id: "one", reachable: true, stability: sample}];
            render();
            for (const text of ["出口已连通", "成功 2 / 3 次", "66.7%", "成功延迟中位数 40.5 ms",
                                "意外掉线 1 次"]) assert.ok(rowText().includes(text), text);
            nodes = [{id: "two", reachable: false, probe_status: "available",
                      stability: {checks: 0, success_pct: null}}];
            render();
            assert.ok(rowText().includes("连通未验证") && rowText().includes("暂无样本"));
            assert.ok(!rowText().includes("0%"));
            nodes = [{id: "three", reachable: false, reachability_ok: false,
                      stability: {checks: 4, successes: 0, success_pct: 0, median_ms: null, drops: 0}}];
            render();
            for (const text of ["连通检测失败", "成功 0 / 4 次", "0%", "成功延迟中位数 —",
                                "意外掉线 0 次"]) assert.ok(rowText().includes(text), text);
            assert.ok(!rowText().includes("暂无样本"));
            state.connectivity_check_enabled = false;
            $("pool_filter").value = "reachable";
            $("pool_filter").onchange();
            assert.ok(rowText().includes("连通检测已关闭"));
            assert.ok($("rows").innerHTML.includes('colspan="9"'));
        """)

    def test_available_filter_and_stable_server_order(self):
        self.run_dashboard("""
            const pure = {probe_status: "available", ready: true};
            nodes = [
                {id: "old", probe_status: "not_checked"},
                {...pure, id: "z", reachable: true, purity_score: 80, latency_ms: 500},
                {...pure, id: "failed", reachability_ok: false, purity_score: 90},
                {...pure, id: "a", reachable: true, purity_score: 95, latency_ms: 5},
                {...pure, id: "unknown"},
                {id: "current", active: true, probe_status: "unavailable"},
                {id: "bad", probe_status: "unavailable", latency_ms: 1}
            ];
            stableSortNodes();
            assert.deepEqual(nodes.map(n => n.id), ["current", "z", "a", "failed", "unknown", "old", "bad"]);
            state.connectivity_check_enabled = true;
            $("pool_filter").value = "available";
            assert.deepEqual(getFilteredNodes().map(n => n.id), ["z", "a"]);
            state.connectivity_check_enabled = false;
            assert.deepEqual(getFilteredNodes().map(n => n.id), ["z", "a", "failed", "unknown"]);
        """)

    def test_active_retest_skips_batch_and_reports_purity_separately(self):
        self.run_dashboard("""
            state = {connectivity_check_enabled: true, active_openvpn_node_id: "active"};
            const pure = {ready: true, probe_status: "available", purity_score: 88};
            const failed = {...pure, id: "one", reachable: false, reachability_ok: false};
            const ok = {...pure, id: "two", reachable: true};
            nodes = [{...ok, id: "active", active: true}, failed, ok];
            const calls = [];
            let toast, result;
            showToast = (message, type) => { toast = {message, type}; };
            load = async () => {};
            fetch = async (url, options) => {
                calls.push([url, options.body && JSON.parse(options.body)]);
                return {json: async () => result};
            };
            render();
            assert.ok($("rows").innerHTML.includes('data-action="retest" data-id="active"'));
            result = {ok: true, ip: "203.0.113.42", latency_ms: 12, reachability_ok: true};
            await retestActiveProxy();
            assert.equal(calls[0][0], "./api/test_proxy");
            assert.ok(toast.message.includes("出口已连通"));
            result = {ok: true, node: failed};
            await testSingleNode(failed.id);
            assert.equal(calls[1][0], "./api/test_node");
            assert.ok(toast.message.includes("纯度通过") && toast.message.includes("连通检测失败"));
            assert.notEqual(toast.type, "success");
            result = {ok: true, nodes: [failed, ok]};
            await $("btn_batch_test").onclick();
            assert.deepEqual(calls[2], ["./api/test_nodes", {ids: ["one", "two"]}]);
            assert.ok(toast.message.includes("2 个纯度通过") && toast.message.includes("1 个已连通"));
            result = {ok: true, nodes: [failed]};
            await $("btn_batch_test").onclick();
            assert.notEqual(toast.type, "success");
            assert.ok(toast.message.includes("0 个已连通"));
            assert.equal(testingNodeIds.size, 0);
        """)


if __name__ == "__main__":
    unittest.main()
