"""Exercise the embedded IPPure UI with the dashboard's network-free JS harness."""

import unittest

import test_stability_ui as dashboard


class IPPureDashboardTests(unittest.TestCase):
    run_dashboard = dashboard.DashboardTests.run_dashboard

    def test_risk_and_purity_are_labelled_in_opposite_directions(self):
        self.assertIn("本地纯度 ↑ / IPPure 风险 ↓", dashboard.MARKUP)
        self.assertIn("纯度越高越好，风险越低越好", dashboard.MARKUP)
        self.assertIn("仅有 IPPure 评分", dashboard.MARKUP)

    def test_measured_zero_is_not_a_placeholder_and_score_threshold_is_configured(self):
        self.run_dashboard("""
            state = {ippure_enabled: true, ippure_max_fraud_score: 0, min_purity_score: 0};
            const node = {id: "measured", exit_ip: "203.0.113.5", purity_score: 0, purity_status: "low",
                          ippure_status: "verified", ippure_fraud_score: 0, ippure_checked_at: 1710000000,
                          ippure_is_residential: false, ippure_is_broadcast: false};
            nodes = [node];
            render();
            const row = $("rows").innerHTML;
            for (const label of ["本地纯度 0", "IPPure 风险 0", "非住宅", "非广播", "查询于"]) {
                assert.ok(row.includes(label), label);
            }
            assert.ok(!row.includes("超限") && !row.includes("原生"));
            assert.ok(purityBadgeHtml(node).includes("badge-ok"));
            assert.ok(purityBadgeHtml({purity_score: 0, purity_status: "unknown", exit_ip: ""}).includes("未测"));
            assert.ok(purityBadgeHtml({}).includes("未测"));
            node.ippure_fraud_score = 1;
            assert.ok(ippureTagsHtml(node).includes("超限"));
            state.ippure_max_fraud_score = 65;
            node.ippure_fraud_score = 65;
            assert.ok(!ippureTagsHtml(node).includes("超限"));
            node.ippure_fraud_score = 66;
            assert.ok(ippureTagsHtml(node).includes("超限") && ippureTagsHtml(node).includes("badge-err"));
        """)

    def test_unverified_states_never_reuse_numeric_scores_or_network_flags(self):
        self.run_dashboard("""
            const cases = {unavailable: "无数据", mismatch: "出口不匹配", invalid: "数据无效",
                           disabled: "已停用", expired: "已过期", unchecked: "未查",
                           timeout: "查询超时", rate_limited: "查询限流", unknown: "未查"};
            for (const [status, label] of Object.entries(cases)) {
                const row = ippureTagsHtml({ippure_status: status, ippure_fraud_score: 4, ippure_is_broadcast: true});
                assert.ok(row.includes(label) && !row.includes("风险 4") && !row.includes("广播"), status);
            }
            assert.ok(ippureTagsHtml({ippure_fraud_score: 8}).includes("未查"));
            for (const raw of [undefined, null, "", false, "0", -1, 101, NaN, Infinity]) {
                assert.notEqual(ippureStatus({ippure_status: "verified", ippure_fraud_score: raw}), "verified");
            }
        """)

    def test_score_filter_composes_with_dedup_and_uses_independent_exit_coverage(self):
        self.run_dashboard("""
            const base = {ready: true, reachable: true, exit_ip: "203.0.113.1", country: "日本",
                          ippure_status: "verified", ippure_fraud_score: 0};
            nodes = [{...base, id: "old", ippure_status: "expired"}, {...base, id: "first"},
                     {...base, id: "next"}, {...base, id: "other", country: "德国", exit_ip: "203.0.113.3"},
                     {...base, id: "missing", ippure_status: "timeout", exit_ip: "203.0.113.4"}];
            state = {ippure_enabled: true, ippure_scored_exits: 2, valid_nodes: 3};
            currentPage = 2;
            $("pool_filter").value = "verified";
            $("ippure_filter").checked = true;
            $("ippure_filter").onchange();
            assert.equal(currentPage, 1);
            assert.deepEqual(currentPageNodes.map(n => n.id), ["first", "other"]);
            $("country_filter").value = "日本";
            $("search").value = "next";
            render();
            assert.deepEqual(currentPageNodes.map(n => n.id), ["next"]);
            assert.equal($("kpi_ippure").textContent, "IPPure 已评分 2 / 3 个出口");
            state.ippure_scored_exits = 0;
            render();
            assert.ok($("kpi_ippure").textContent.includes("0 / 3"));
            state.ippure_enabled = false;
            render();
            assert.ok($("ippure_filter").disabled && !$("ippure_filter").checked);
            assert.ok($("kpi_ippure").textContent.includes("已停用"));
            assert.ok($("rows").innerHTML.includes("IPPure 已停用"));
        """)

    def test_active_gateway_prefers_live_scores_and_never_mixes_different_exits(self):
        self.run_dashboard("""
            const node = {id: "active", active: true, ip: "198.18.0.1", exit_ip: "203.0.113.2",
                          ippure_status: "verified", ippure_fraud_score: 32, purity_score: 93,
                          owner: "old-network", ippure_is_broadcast: true};
            const card = () => { renderActiveCard(node); return $("active_node_card").innerHTML; };
            state = {proxy_ip: node.exit_ip};
            assert.ok(card().includes("IPPure 风险 32"));
            state.proxy_ip = "203.0.113.4";
            assert.ok(card().includes("IPPure 未查") && card().includes("本地纯度 未测"));
            assert.ok(!card().includes("old-network"));
            Object.assign(state, {proxy_ippure_status: "verified", proxy_ippure_fraud_score: 0,
                                  proxy_purity_score: 0, proxy_owner: "new-network"});
            assert.ok(card().includes("IPPure 风险 0") && card().includes("本地纯度 0"));
            assert.ok(card().includes("new-network") && !card().includes("广播"));
            state.proxy_ip = node.exit_ip;
            state.proxy_ippure_status = "timeout";
            assert.ok(card().includes("IPPure 查询超时") && !card().includes("风险 32"));
            nodes = [node];
            render();
            assert.ok($("rows").innerHTML.includes("IPPure 查询超时"));
            assert.ok($("rows").innerHTML.includes("本地纯度 0"));
            $("ippure_filter").checked = true;
            assert.deepEqual(getFilteredNodes(), []);
            delete state.proxy_ippure_fraud_score;
            state.proxy_ippure_status = "verified";
            assert.ok(card().includes("IPPure 无数据") && !card().includes("风险 32"));
        """)


if __name__ == "__main__":
    unittest.main()
