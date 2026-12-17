import SwiftUI

// MARK: - 通用格式化与小组件（各页面共用）

/// 字节数格式化：B / KB / MB / GB（1024 进制）。
func formatBytes(_ bytes: Int64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"]
    var value = Double(max(0, bytes))
    var unit = 0
    while value >= 1024, unit < units.count - 1 {
        value /= 1024
        unit += 1
    }
    if unit == 0 { return "\(Int64(value)) B" }
    return String(format: "%.1f %@", value, units[unit])
}

/// 速率格式化（字节/秒）。
func formatRate(_ bytesPerSecond: Double) -> String {
    if bytesPerSecond < 1 { return "0 B/s" }
    return formatBytes(Int64(bytesPerSecond)) + "/s"
}

/// 连接时长格式化：HH:MM:SS。
func formatDuration(_ seconds: TimeInterval) -> String {
    let total = max(0, Int(seconds))
    return String(format: "%02d:%02d:%02d", total / 3600, (total % 3600) / 60, total % 60)
}

/// 延迟着色：<200ms 绿、<500ms 橙、其余红。
func latencyColor(_ ms: Int) -> Color {
    ms < 200 ? .green : (ms < 500 ? .orange : .red)
}

/// 延迟胶囊标签；nil（未测/不可达）显示灰色「—」。
struct LatencyPill: View {
    let ms: Int?
    var body: some View {
        Group {
            if let ms {
                Text(ms == 0 ? "直连" : "\(ms) ms")
                    .foregroundStyle(latencyColor(ms))
            } else {
                Text("—").foregroundStyle(.secondary)
            }
        }
        .font(.caption.monospacedDigit().weight(.medium))
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        // iOS 26 液态玻璃胶囊（按延迟着色），低版本材质回退，见 LiquidGlass.swift。
        .liquidGlassCapsule(tint: ms.map { latencyColor($0).opacity(0.4) })
    }
}

/// 节点协议小徽标（SS / TROJAN / SOCKS5 …）。
struct KindBadge: View {
    let text: String
    var body: some View {
        Text(text.uppercased())
            .font(.caption2.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(RoundedRectangle(cornerRadius: 5).fill(Color.secondary.opacity(0.12)))
    }
}

/// 策略名胶囊：DIRECT 灰、REJECT 红、其余主题色。
struct PolicyPill: View {
    let policy: String
    var body: some View {
        Text(policy)
            .font(.caption.weight(.medium))
            .lineLimit(1)
            .foregroundStyle(policy == "REJECT" ? .red
                             : (policy == "DIRECT" ? .secondary : .accentColor))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Capsule().fill(Color.secondary.opacity(0.10)))
    }
}

/// 空状态占位（图标 + 标题 + 说明）。
struct EmptyStateView: View {
    let systemImage: String
    let title: String
    var message: String?
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.largeTitle)
                .foregroundStyle(.secondary)
            Text(title).font(.headline)
            if let message {
                Text(message)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 24)
    }
}

/// 首页流量等指标卡。
struct StatCard: View {
    let title: String
    let value: String
    let detail: String
    let systemImage: String
    let tint: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: systemImage)
                .font(.caption.weight(.medium))
                .foregroundStyle(tint)
            Text(value)
                .font(.title3.bold().monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            Text(detail)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        // iOS 26 液态玻璃卡，低版本材质回退，见 LiquidGlass.swift。
        .liquidGlassRounded(cornerRadius: 14)
    }
}

/// 速率迷你曲线（自绘 Path，避免引入 Charts 的版本差异）。
struct RateSparkline: View {
    let samples: [TrafficSample]
    var body: some View {
        GeometryReader { geo in
            let maxRate = max(samples.map { max($0.uploadRate, $0.downloadRate) }.max() ?? 1, 1)
            ZStack {
                line(values: samples.map(\.downloadRate), maxRate: maxRate, size: geo.size)
                    .stroke(Color.green, style: StrokeStyle(lineWidth: 2, lineJoin: .round))
                line(values: samples.map(\.uploadRate), maxRate: maxRate, size: geo.size)
                    .stroke(Color.orange, style: StrokeStyle(lineWidth: 2, lineJoin: .round))
            }
        }
        .frame(height: 56)
    }

    private func line(values: [Double], maxRate: Double, size: CGSize) -> Path {
        Path { path in
            guard values.count > 1 else { return }
            let stepX = size.width / CGFloat(values.count - 1)
            for (index, value) in values.enumerated() {
                let x = stepX * CGFloat(index)
                let y = size.height - CGFloat(value / maxRate) * (size.height - 4) - 2
                if index == 0 { path.move(to: CGPoint(x: x, y: y)) }
                else { path.addLine(to: CGPoint(x: x, y: y)) }
            }
        }
    }
}
