import SwiftUI

/// 规则页：按配置顺序展示、搜索、按策略过滤、类型着色徽标。
struct RuleListView: View {
    @EnvironmentObject var state: AppState
    @State private var searchText = ""
    @State private var policyFilter: String?

    private var policies: [String] {
        var seen: [String] = []
        for rule in state.profile.rules where !seen.contains(rule.policy) {
            seen.append(rule.policy)
        }
        return seen
    }

    private var filteredRules: [(index: Int, rule: Rule)] {
        state.profile.rules.enumerated().compactMap { index, rule in
            if let policyFilter, rule.policy != policyFilter { return nil }
            if !searchText.isEmpty,
               !rule.type.localizedCaseInsensitiveContains(searchText),
               !rule.value.localizedCaseInsensitiveContains(searchText),
               !rule.policy.localizedCaseInsensitiveContains(searchText) {
                return nil
            }
            return (index: index, rule: rule)
        }
    }

    var body: some View {
        List {
            if state.profile.rules.isEmpty {
                EmptyStateView(systemImage: "list.bullet.rectangle",
                               title: "没有规则",
                               message: "到「配置」页编辑 [Rule] 段后，这里会按匹配顺序显示。")
            } else if filteredRules.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的规则",
                               message: "换个关键词或清除策略过滤试试。")
            } else {
                Section {
                    ForEach(filteredRules, id: \.index) { item in
                        ruleRow(index: item.index, rule: item.rule)
                    }
                } header: {
                    Text("共 \(state.profile.rules.count) 条，显示 \(filteredRules.count) 条")
                } footer: {
                    Text("规则自上而下匹配，命中第一条即决定策略；FINAL 为兜底规则。")
                }
            }
        }
        .navigationTitle("规则")
        .searchable(text: $searchText, prompt: "搜索类型、域名或策略")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Button {
                        policyFilter = nil
                    } label: {
                        Label("全部策略", systemImage: policyFilter == nil ? "checkmark" : "line.3.horizontal.decrease.circle")
                    }
                    ForEach(policies, id: \.self) { policy in
                        Button {
                            policyFilter = policy
                        } label: {
                            Label(policy, systemImage: policyFilter == policy ? "checkmark" : "circle")
                        }
                    }
                } label: {
                    Image(systemName: policyFilter == nil
                          ? "line.3.horizontal.decrease.circle"
                          : "line.3.horizontal.decrease.circle.fill")
                }
            }
        }
    }

    private func ruleRow(index: Int, rule: Rule) -> some View {
        HStack(spacing: 10) {
            Text("\(index + 1)")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(width: 28, alignment: .trailing)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(rule.type)
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(typeColor(rule.type))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 5)
                            .fill(typeColor(rule.type).opacity(0.12)))
                    if !rule.options.isEmpty {
                        Text(rule.options.keys.sorted().joined(separator: ", "))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                if !rule.value.isEmpty {
                    Text(rule.value)
                        .font(.subheadline)
                        .lineLimit(2)
                }
            }
            Spacer()
            PolicyPill(policy: rule.policy)
        }
        .padding(.vertical, 2)
    }

    private func typeColor(_ type: String) -> Color {
        switch type.uppercased() {
        case "FINAL": return .purple
        case "GEOIP": return .teal
        case "RULE-SET", "DOMAIN-SET": return .indigo
        case let t where t.hasPrefix("IP-CIDR"): return .orange
        case let t where t.hasPrefix("DOMAIN"): return .blue
        default: return .secondary
        }
    }
}
