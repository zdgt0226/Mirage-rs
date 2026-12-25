import XCTest
@testable import Mirage

/// Unit tests for MirageMac pure-Swift models: `NodeItem`, `BackupV3Document` (v3 + v2 compat),
/// and `ClickToRuleHelper`. Strictly uses RFC 5737 / RFC 3849 / `example.com` placeholders only.
final class MirageModelsTests: XCTestCase {

    // MARK: - NodeItem URI Parsing & Round-Trip

    func testNodeUriBuildAndParseRoundTripIpv4AndIpv6() {
        let v4Uri = NodeItem.buildUri(
            server: "203.0.113.10",
            port: 443,
            password: "demo+pass/word=1",
            sni: "cdn.example.com",
            pfs: true,
            poolSize: 16,
            udpMux: true
        )
        let parsedV4 = NodeItem.parse(uri: v4Uri, name: "Edge-V4")
        XCTAssertNotNil(parsedV4)
        XCTAssertEqual(parsedV4?.server, "203.0.113.10")
        XCTAssertEqual(parsedV4?.port, 443)
        XCTAssertEqual(parsedV4?.password, "demo+pass/word=1")
        XCTAssertEqual(parsedV4?.sni, "cdn.example.com")
        XCTAssertEqual(parsedV4?.pfs, true)
        XCTAssertEqual(parsedV4?.poolSize, 16)
        XCTAssertEqual(parsedV4?.udpMux, true)
        XCTAssertFalse(parsedV4?.redactedUri.contains("demo+pass") ?? true)

        let v6Uri = NodeItem.buildUri(
            server: "2001:db8::42",
            port: 8443,
            password: "v6-demo-secret",
            sni: "ipv6.example.com",
            pfs: false,
            poolSize: 8,
            udpMux: false
        )
        let parsedV6 = NodeItem.parse(uri: v6Uri)
        XCTAssertNotNil(parsedV6)
        XCTAssertEqual(parsedV6?.server, "2001:db8::42")
        XCTAssertEqual(parsedV6?.port, 8443)
        XCTAssertEqual(parsedV6?.password, "v6-demo-secret")
        XCTAssertEqual(parsedV6?.sni, "ipv6.example.com")
        XCTAssertEqual(parsedV6?.pfs, false)
        XCTAssertEqual(parsedV6?.poolSize, 8)
        XCTAssertEqual(parsedV6?.udpMux, false)
    }

    func testNodeExtractionAndLatencySortOrder() {
        let rawText = """
        mirage://demo-a@198.51.100.1:443?sni=a.example.com#Alpha
        not-a-node https://example.com
        mirage://demo-b@198.51.100.2:443?sni=b.example.com#Beta
        mirage://demo-a@198.51.100.1:443?sni=a.example.com#Alpha
        """
        let extracted = NodeItem.extractNodes(from: rawText)
        XCTAssertEqual(extracted.count, 2)
        XCTAssertEqual(extracted[0].name, "Alpha")
        XCTAssertEqual(extracted[1].name, "Beta")

        let unreachable = NodeItem(uri: "mirage://p@192.0.2.1:443?sni=u.example.com", name: "Dead", latencyMs: nil, testError: "Timeout")
        let untested = NodeItem(uri: "mirage://p@192.0.2.2:443?sni=n.example.com", name: "Untested", latencyMs: nil)
        let slow = NodeItem(uri: "mirage://p@192.0.2.3:443?sni=s.example.com", name: "Slow", latencyMs: 220)
        let fast = NodeItem(uri: "mirage://p@192.0.2.4:443?sni=f.example.com", name: "Fast", latencyMs: 38)

        let sorted = NodeItem.sortByLatency([unreachable, untested, slow, fast])
        XCTAssertEqual(sorted.map(\.name), ["Fast", "Slow", "Untested", "Dead"])
    }

    // MARK: - Backup v3 Round-Trip, v2 Compatibility & Security Guardrails

    func testBackupV3RoundTripPreservesCompositeRulesAndSettings() throws {
        let node = NodeItem(
            uri: "mirage://demo-pass@203.0.113.20:443?sni=cdn.example.com&pfs=1",
            name: "Primary-Test"
        )
        let compositeRule = CompositeRule(
            id: "rule_work_and",
            name: "Work Direct HTTPS",
            enabled: true,
            logic: .and,
            conditions: [
                RuleCondition(type: .domainSuffix, pattern: "corp.example.com"),
                RuleCondition(type: .port, pattern: "443"),
                RuleCondition(type: .processName, pattern: "Safari"),
            ],
            action: .direct
        )
        let rejectRule = CompositeRule(
            id: "rule_ads_reject",
            name: "Reject Ads",
            enabled: false,
            logic: .or,
            conditions: [
                RuleCondition(type: .geosite, pattern: "category-ads-all"),
                RuleCondition(type: .ipCidr, pattern: "198.51.100.0/24"),
            ],
            action: .reject
        )

        let original = BackupV3Document(
            nodes: [node],
            selectedIndex: 0,
            rules: [compositeRule, rejectRule],
            defaultAction: .proxy,
            directDns: "203.0.113.53",
            remoteDns: "2001:db8::53",
            geositeUrl: "https://assets.example.com/geosite.dat",
            geoipUrl: "https://assets.example.com/geoip.dat",
            outboundMode: 1,
            poolSize: 16,
            app: "mirage-macos",
            version: 3
        )

        let json = try original.encodePrettyJSON()
        let decoded = try BackupV3Document.decode(from: json)

        XCTAssertEqual(decoded.version, 3)
        XCTAssertEqual(decoded.nodes.count, 1)
        XCTAssertEqual(decoded.nodes[0].uri, node.uri)
        XCTAssertEqual(decoded.selectedIndex, 0)
        XCTAssertEqual(decoded.rules.count, 2)
        XCTAssertEqual(decoded.rules[0].logic, .and)
        XCTAssertEqual(decoded.rules[0].conditions.count, 3)
        XCTAssertEqual(decoded.rules[0].action, .direct)
        XCTAssertEqual(decoded.rules[1].enabled, false)
        XCTAssertEqual(decoded.rules[1].action, .reject)
        XCTAssertEqual(decoded.directDns, "203.0.113.53")
        XCTAssertEqual(decoded.remoteDns, "2001:db8::53")
        XCTAssertEqual(decoded.outboundMode, 1)
        XCTAssertEqual(decoded.poolSize, 16)
    }

    func testBackupV2LegacyRulesAndSecurityFiltering() throws {
        let v2Json = """
        {
          "version": 2,
          "nodes": [
            { "uri": "http://203.0.113.1:80", "name": "UnsafeHTTP" },
            { "uri": "mirage://ok-pass@192.0.2.15:443?sni=ok.example.com", "name": "SafeNode" }
          ],
          "rules": [
            { "type": "domain", "kind": "suffix", "pattern": "example.com", "action": "direct" },
            { "type": "domain", "kind": "exact", "pattern": "api.example.com", "action": "block" },
            { "type": "ip", "kind": "cidr", "pattern": "198.51.100.0/24", "action": "proxy" }
          ],
          "direct_dns": "dns.example.com",
          "remote_dns": "203.0.113.53",
          "geosite_url": "http://insecure.example.com/geosite.dat",
          "geoip_url": "https://secure.example.com/geoip.dat",
          "outbound_mode": 9,
          "pool_size": 0
        }
        """

        let decoded = try BackupV3Document.decode(from: v2Json)
        XCTAssertEqual(decoded.nodes.count, 1)
        XCTAssertEqual(decoded.nodes[0].name, "SafeNode")

        XCTAssertEqual(decoded.rules.count, 3)
        XCTAssertEqual(decoded.rules[0].conditions, [RuleCondition(type: .domainSuffix, pattern: "example.com")])
        XCTAssertEqual(decoded.rules[0].action, .direct)
        XCTAssertEqual(decoded.rules[1].conditions, [RuleCondition(type: .domainExact, pattern: "api.example.com")])
        XCTAssertEqual(decoded.rules[1].action, .reject)
        XCTAssertEqual(decoded.rules[2].conditions, [RuleCondition(type: .ipCidr, pattern: "198.51.100.0/24")])

        // Security & range checks
        XCTAssertNil(decoded.directDns)
        XCTAssertEqual(decoded.remoteDns, "203.0.113.53")
        XCTAssertNil(decoded.geositeUrl)
        XCTAssertEqual(decoded.geoipUrl, "https://secure.example.com/geoip.dat")
        XCTAssertNil(decoded.outboundMode)
        XCTAssertNil(decoded.poolSize)
    }

    // MARK: - ClickToRuleHelper

    func testSuggestConditionsForDomainIpv4AndIpv6() {
        let domainChips = ClickToRuleHelper.suggestConditions(for: "api.assets.example.com:443", process: "Safari")
        XCTAssertEqual(domainChips.map(\.type), ["domain_suffix", "domain_exact", "port", "process_name"])
        XCTAssertEqual(domainChips.map(\.pattern), ["example.com", "api.assets.example.com", "443", "Safari"])

        let ipv4Chips = ClickToRuleHelper.suggestConditions(for: "203.0.113.9:8443", process: nil)
        XCTAssertEqual(ipv4Chips.map(\.type), ["ip_cidr", "port"])
        XCTAssertEqual(ipv4Chips.map(\.pattern), ["203.0.113.9/32", "8443"])

        let ipv6Chips = ClickToRuleHelper.suggestConditions(for: "[2001:db8::10]:443", process: "curl")
        XCTAssertEqual(ipv6Chips.map(\.type), ["ip_cidr", "port", "process_name"])
        XCTAssertEqual(ipv6Chips.map(\.pattern), ["2001:db8::10/128", "443", "curl"])
    }

    func testClickToRuleUpsertEditExistingInsertBeforeMatchedAndInsertTop() {
        let disabledRule = CompositeRule(
            id: "r_disabled",
            name: "Disabled",
            enabled: false,
            logic: .or,
            conditions: [RuleCondition(type: .domainSuffix, pattern: "disabled.example.com")],
            action: .direct
        )
        let rule0 = CompositeRule(
            id: "r_first",
            name: "Broad Example",
            enabled: true,
            logic: .or,
            conditions: [RuleCondition(type: .domainSuffix, pattern: "example.com")],
            action: .proxy
        )
        let rule1 = CompositeRule(
            id: "r_second",
            name: "Net Test",
            enabled: true,
            logic: .or,
            conditions: [RuleCondition(type: .domainSuffix, pattern: "test.example")],
            action: .direct
        )
        let base = [disabledRule, rule0, rule1]

        // "rule#0" resolves to index 1 because index 0 is disabled
        XCTAssertEqual(ClickToRuleHelper.findMatchedRuleIndex(in: base, matchedRule: "rule#0"), 1)
        XCTAssertNil(ClickToRuleHelper.findMatchedRuleIndex(in: base, matchedRule: "default"))

        let overrideRule = CompositeRule(
            id: "r_override",
            name: "API Direct",
            enabled: true,
            logic: .or,
            conditions: [RuleCondition(type: .domainExact, pattern: "api.example.com")],
            action: .direct
        )

        // InsertBeforeMatched places override right before matched rule at index 1
        let inserted = ClickToRuleHelper.upsertRule(
            existing: base,
            matchedRule: "rule#0",
            newRule: overrideRule,
            strategy: .insertBeforeMatched
        )
        XCTAssertFalse(inserted.editedExisting)
        XCTAssertEqual(inserted.affectedIndex, 1)
        XCTAssertEqual(inserted.rules[1].id, "r_override")
        XCTAssertEqual(inserted.rules[2].id, "r_first")

        // EditExisting replaces matched rule in place
        let editedRule = CompositeRule(
            id: "r_first",
            name: "Broad Example Direct",
            enabled: true,
            logic: .or,
            conditions: rule0.conditions,
            action: .direct
        )
        let edited = ClickToRuleHelper.upsertRule(
            existing: base,
            matchedRule: "rule#0",
            newRule: editedRule,
            strategy: .editExisting
        )
        XCTAssertTrue(edited.editedExisting)
        XCTAssertEqual(edited.affectedIndex, 1)
        XCTAssertEqual(edited.rules.count, 3)
        XCTAssertEqual(edited.rules[1].action, .direct)

        // InsertTop always inserts at index 0
        let top = ClickToRuleHelper.upsertRule(
            existing: base,
            matchedRule: "default",
            newRule: overrideRule,
            strategy: .insertTop
        )
        XCTAssertFalse(top.editedExisting)
        XCTAssertEqual(top.affectedIndex, 0)
        XCTAssertEqual(top.rules[0].id, "r_override")
    }

    // MARK: - Phase 3: AppSettings Backward-Compat, Backup MTU & Command Palette Matcher

    func testAppSettingsPhase3BackwardCompatibleDecodeAndMtuRoundTrip() throws {
        // Legacy state.json without Phase 3 keys must decode cleanly with safe defaults
        let legacyJson = """
        {
          "listenPort": 7891,
          "allowLan": false,
          "autoSystemProxy": true,
          "bypassDomains": ["127.0.0.1", "localhost"],
          "directDns": "203.0.113.53",
          "remoteDns": "2001:db8::53",
          "poolSize": 16,
          "launchAtLogin": false,
          "hideDockOnClose": true,
          "showMenuBarSpeed": false,
          "geodataDir": ""
        }
        """
        let decodedLegacy = try JSONDecoder().decode(AppSettings.self, from: Data(legacyJson.utf8))
        XCTAssertEqual(decodedLegacy.listenPort, 7891)
        XCTAssertFalse(decodedLegacy.tunEnabled)
        XCTAssertEqual(decodedLegacy.tunMtu, 1500)
        XCTAssertFalse(decodedLegacy.enableQuicTransport)
        XCTAssertEqual(decodedLegacy.brutalRateMbps, 0)

        // Phase 3 fields round-trip
        let modern = AppSettings(
            listenPort: 7890,
            tunEnabled: true,
            tunMtu: 1420,
            enableQuicTransport: true,
            brutalRateMbps: 200
        )
        let encoded = try JSONEncoder().encode(modern)
        let decodedModern = try JSONDecoder().decode(AppSettings.self, from: encoded)
        XCTAssertTrue(decodedModern.tunEnabled)
        XCTAssertEqual(decodedModern.tunMtu, 1420)
        XCTAssertTrue(decodedModern.enableQuicTransport)
        XCTAssertEqual(decodedModern.brutalRateMbps, 200)

        // Backup v3 MTU validation: valid 1280..9000 kept, invalid out-of-range stripped to nil
        let backupValid = BackupV3Document(mtu: 4096)
        let decodedValid = try BackupV3Document.decode(from: try backupValid.encodePrettyJSON())
        XCTAssertEqual(decodedValid.mtu, 4096)

        let backupInvalidMtu = """
        { "version": 3, "mtu": 500 }
        """
        let decodedInvalid = try BackupV3Document.decode(from: backupInvalidMtu)
        XCTAssertNil(decodedInvalid.mtu)
    }

    func testCommandPaletteMatcherRankingAndFuzzySubsequence() {
        let items = [
            CommandPaletteItem(id: "nav.settings", title: "Go to Settings", subtitle: "Open Settings panel", category: .navigate, systemImage: "gearshape", keywords: ["preferences"]),
            CommandPaletteItem(id: "mode.global", title: "Switch Mode: Global", subtitle: "Hot-switch routing mode", category: .mode, systemImage: "arrow.triangle.branch", keywords: ["outbound"]),
            CommandPaletteItem(id: "node.hk", title: "Global Edge HK", subtitle: "203.0.113.10:443", category: .node, systemImage: "server.rack", keywords: ["hongkong"]),
            CommandPaletteItem(id: "action.check", title: "Run Connectivity Self-Check", subtitle: "Diagnose DNS and node", category: .action, systemImage: "stethoscope", keywords: ["ping", "dns"]),
        ]

        // Empty query preserves original order
        XCTAssertEqual(CommandPaletteMatcher.filter(query: "   ", items: items).map(\.id), items.map(\.id))

        // Prefix match ("Global Edge HK") outranks substring match ("Switch Mode: Global")
        let globalMatches = CommandPaletteMatcher.filter(query: "global", items: items)
        XCTAssertEqual(globalMatches.map(\.id), ["node.hk", "mode.global"])

        // Keyword match ("ping" in action.check) outranks incidental fuzzy subsequence ("o[p]en sett[ing]s")
        let dnsMatches = CommandPaletteMatcher.filter(query: "ping", items: items)
        XCTAssertEqual(dnsMatches.first?.id, "action.check")
        XCTAssertEqual(CommandPaletteMatcher.filter(query: "dns", items: items).map(\.id), ["action.check"])

        // Fuzzy subsequence match ("rcsc" -> "Run Connectivity Self-Check")
        let fuzzyMatches = CommandPaletteMatcher.filter(query: "rcsc", items: items)
        XCTAssertEqual(fuzzyMatches.map(\.id), ["action.check"])

        // Non-matching query returns empty
        XCTAssertTrue(CommandPaletteMatcher.filter(query: "zzzz-no-match", items: items).isEmpty)
    }
}
