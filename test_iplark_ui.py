"""Run the embedded IPLark controls with a local, in-memory dashboard."""

import unittest

import test_stability_ui as dashboard


class IPLarkDashboardTests(unittest.TestCase):
    run_dashboard = dashboard.DashboardTests.run_dashboard

    def test_iplark_scores_are_independent_and_preserve_both_endpoints(self):
        self.assertIn("仅有 IPLark 评分", dashboard.MARKUP)
        self.assertIn("仅有 IPPure 评分", dashboard.MARKUP)
        self.run_dashboard("""
            state = {iplark_enabled: true, ippure_max_fraud_score: 0};
            for (const score of [0, 57.5, 100]) {
                const badge = iplarkBadgeHtml({iplark_status: "verified", iplark_score: score,
                                               iplark_checked_at: 1710000000});
                assert.ok(badge.includes(">IPLark 评分 " + score + "</span>"));
                assert.ok(badge.includes("查询于") && badge.includes("badge-cyan"));
                assert.ok(badge.includes('title="IPLark 评分 0–100 分，越高越好'));
                assert.ok(badge.includes("IPPure 风险分越低越好"));
                assert.ok(badge.includes("IPLark 评分不参与自动切换"));
                assert.ok(!badge.includes("超限"));
            }
            for (const bad of [undefined, null, "", "0", true, false, Infinity, NaN, -1, 101]) {
                assert.notEqual(iplarkStatus({iplark_status: "verified", iplark_score: bad}), "verified");
            }
            const labels = {unchecked:"未查", disabled:"已停用", timeout:"查询超时", mismatch:"出口不匹配",
                            invalid:"数据无效", unavailable:"无数据", rate_limited:"查询限流", expired:"已过期",
                            blocked:"查询受阻", busy:"服务繁忙", pending:"查询中"};
            for (const [status, label] of Object.entries(labels)) {
                const html = iplarkBadgeHtml({iplark_status: status, iplark_score: 37});
                assert.ok(html.includes(label) && !html.includes("评分 37"), status);
            }
            assert.ok(iplarkBadgeHtml({ippure_status: "verified", ippure_fraud_score: 37}).includes("未查"));
        """)

    def test_combined_filter_runs_before_dedup_and_keeps_global_counts(self):
        self.run_dashboard("""
            state = {iplark_enabled: true, iplark_scored_exits: 2, ippure_scored_exits: 3, valid_nodes: 4};
            const both = {reachable: true, exit_ip: "203.0.113.1", iplark_status: "verified",
                          iplark_score: 0, ippure_status: "verified", ippure_fraud_score: 13};
            nodes = [{...both, id: "pure", iplark_status: "expired"}, {...both, id: "both"},
                     {...both, id: "lark", exit_ip: "203.0.113.2", ippure_status: "unavailable"}];
            currentPage = 3;
            $("pool_filter").value = "reachable";
            $("iplark_filter").checked = true;
            $("iplark_filter").onchange();
            assert.equal(currentPage, 1);
            assert.deepEqual(currentPageNodes.map(n => n.id), ["both", "lark"]);
            $("ippure_filter").checked = true;
            $("ippure_filter").onchange();
            assert.deepEqual(currentPageNodes.map(n => n.id), ["both"]);
            const rows = $("rows").innerHTML;
            assert.ok(rows.includes("IPLark 评分 0") && rows.includes("IPPure 风险 13"));
            assert.ok(rows.includes("单独检测该节点时也会尝试获取 IPLark 评分"));
            assert.ok($("kpi_iplark").textContent.includes("2 / 4"));
            assert.ok($("kpi_ippure").textContent.includes("3 / 4"));
            $("search").value = "missing";
            render();
            assert.ok($("rows").innerHTML.includes("IPPure 与 IPLark"));
            state.iplark_enabled = false;
            render();
            assert.ok($("iplark_filter").disabled && !$("iplark_filter").checked);
            assert.ok($("ippure_filter").checked && !$("ippure_filter").disabled);
            assert.ok($("kpi_iplark").textContent.includes("已停用"));
        """)

    def test_live_gateway_does_not_mix_measurements_or_exits(self):
        self.run_dashboard("""
            nodes = [{id: "one", active: true, exit_ip: "203.0.113.1", iplark_status: "verified",
                      iplark_score: 91, ippure_status: "verified", ippure_fraud_score: 10}];
            state = {proxy_ip: nodes[0].exit_ip, proxy_iplark_status: "verified", proxy_iplark_score: 0};
            render();
            const card = () => $("active_node_card").innerHTML;
            assert.ok(card().includes("IPLark 评分 0") && card().includes("IPPure 风险 10"));
            assert.ok($("rows").innerHTML.includes("IPLark 评分 0"));
            delete state.proxy_iplark_score;
            render();
            assert.ok(card().includes("IPLark 无数据") && !card().includes("评分 91"));
            assert.ok(card().includes('href="https://iplark.com/check"'));
            assert.ok(card().includes("请先核对出口 IP"));
            $("iplark_filter").checked = true;
            assert.deepEqual(getFilteredNodes(), []);
            delete state.proxy_iplark_status;
            state.proxy_ip = "203.0.113.2";
            render();
            assert.ok(card().includes("IPLark 未查") && !card().includes("评分 91"));
            assert.ok(card().includes("查 IPLark"));
        """)

    def test_lookup_is_single_flight_independent_of_node_tests_and_refreshes_on_success(self):
        self.run_dashboard("""
            nodes = [{id: "active", active: true, exit_ip: "203.0.113.1"}];
            state = {iplark_enabled: true, proxy_ip: nodes[0].exit_ip};
            const calls = [];
            let finish, toast;
            testingNodeIds.add("unrelated");
            fetch = (url, options) => {
                calls.push([url, options.method]);
                return new Promise(resolve => {finish = resolve;});
            };
            load = async () => {
                calls.push("reload");
                state.proxy_iplark_status = "verified";
                state.proxy_iplark_score = 0;
            };
            showToast = (message, type) => {toast = {message, type};};
            const pending = checkActiveIPLark();
            await checkActiveIPLark();
            render();
            assert.deepEqual(calls, [["./api/test_iplark", "POST"]]);
            assert.deepEqual([...testingNodeIds], ["unrelated"]);
            assert.ok($("active_node_card").innerHTML.includes('aria-busy="true"'));
            finish({json: async () => ({ok: true, iplark_status: "verified", iplark_score: 0})});
            await pending;
            assert.equal(calls[1], "reload");
            assert.equal(toast.type, "success");
            assert.ok(toast.message.includes("IPLark 评分 0"));
            assert.ok($("active_node_card").innerHTML.includes("IPLark 评分 0"));
            assert.equal(iplarkInFlight, false);
        """)

    def test_lookup_failure_pending_disabled_and_exit_changes(self):
        self.run_dashboard("""
            nodes = [{id: "active", active: true, exit_ip: "203.0.113.1"}];
            state = {iplark_enabled: false, proxy_ip: nodes[0].exit_ip};
            let reply, calls = 0, refreshes = 0, toast;
            showToast = (message, type) => {toast = {message, type};};
            load = async () => {refreshes++;};
            fetch = async () => {calls++; return {json: async () => reply};};
            await checkActiveIPLark();
            assert.equal(calls, 0);
            state.iplark_enabled = true;
            state.proxy_iplark_status = "pending";
            render();
            assert.ok($("active_node_card").innerHTML.includes("查 IPLark"));
            for (const status of ["busy", "timeout", "blocked", "rate_limited", "pending"]) {
                reply = {ok: false, iplark_status: status};
                await checkActiveIPLark();
                assert.ok(toast.message.includes(iplarkLabels[status]), status);
                assert.notEqual(toast.type, "success");
                assert.equal(iplarkInFlight, false);
            }
            assert.equal(refreshes, 5);
            fetch = async () => {throw new Error("offline");};
            await checkActiveIPLark();
            assert.equal(refreshes, 6);
            assert.equal(toast.type, "error");
            assert.equal(iplarkInFlight, false);
            fetch = async () => ({json: async () => ({ok: true, iplark_status: "verified", iplark_score: 99})});
            load = async () => {state.proxy_ip = "203.0.113.2";};
            await checkActiveIPLark();
            assert.ok(toast.message.includes("出口已变化") && !toast.message.includes("99"));
        """)


if __name__ == "__main__":
    unittest.main()
