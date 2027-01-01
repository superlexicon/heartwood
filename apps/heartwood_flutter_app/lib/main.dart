import 'package:flutter/material.dart';

import 'core/bridge/heartwood_bridge.dart';
import 'core/client/heartwood_repository.dart';
import 'core/keystore/hardware_keystore_service.dart';
import 'features/admin/admin_console_tab.dart';
import 'features/auth/auth_screen.dart';
import 'features/blobs/blobs_tab.dart';
import 'features/devices/device_keys_tab.dart';
import 'features/wallets_sse/wallets_sse_tab.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final repository = HeartwoodRepository(
    bridge: HeartwoodCoreBridge(),
    keystore: const OsSecureKeystoreVault(),
  );
  runApp(HeartwoodReferenceApp(repository: repository));
}

class HeartwoodReferenceApp extends StatefulWidget {
  const HeartwoodReferenceApp({
    super.key,
    required this.repository,
    this.initialBundleJson,
  });

  final HeartwoodRepository repository;
  final Map<String, dynamic>? initialBundleJson;

  @override
  State<HeartwoodReferenceApp> createState() => _HeartwoodReferenceAppState();
}

class _HeartwoodReferenceAppState extends State<HeartwoodReferenceApp> {
  ClusterSessionInfo? _cluster;
  LoginSessionInfo? _session;
  Map<String, dynamic>? _bundleJson;
  int _tabIndex = 0;

  Future<void> _logout() async {
    final s = _session;
    if (s != null) {
      await widget.repository.logoutSession(s.sessionHandle);
    }
    setState(() {
      _session = null;
      _tabIndex = 0;
    });
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Heartwood Vault & Admin Reference',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorSchemeSeed: const Color(0xFF1B5E20),
        useMaterial3: true,
      ),
      home: (_cluster == null || _session == null)
          ? AuthScreen(
              repository: widget.repository,
              initialBundleJson: widget.initialBundleJson,
              onAuthenticated: (cluster, session, bundle) {
                setState(() {
                  _cluster = cluster;
                  _session = session;
                  _bundleJson = bundle;
                });
              },
            )
          : Scaffold(
              appBar: AppBar(
                title: Text(
                  'Heartwood Vault • ${_session!.profile.displayName} (${_session!.keyId})',
                ),
                actions: [
                  TextButton.icon(
                    key: const Key('logout_btn'),
                    onPressed: _logout,
                    icon: const Icon(Icons.lock_outline),
                    label: const Text('Lock & Zeroize'),
                  ),
                ],
              ),
              body: IndexedStack(
                index: _tabIndex,
                children: [
                  WalletsAndSseTab(
                    repository: widget.repository,
                    sessionHandle: _session!.sessionHandle,
                    initialProfile: _session!.profile,
                  ),
                  DeviceKeysTab(
                    repository: widget.repository,
                    platform: _cluster!.platform,
                    accountId: _session!.accountId,
                    currentKeyId: _session!.keyId,
                    sessionHandle: _session!.sessionHandle,
                    initialKeys: _session!.keys,
                  ),
                  ChunkedBlobsTab(
                    repository: widget.repository,
                    clusterHandle: _cluster!.clusterHandle,
                    sessionHandle: _session!.sessionHandle,
                  ),
                  AdminConsoleTab(
                    repository: widget.repository,
                    clusterHandle: _cluster!.clusterHandle,
                    bundleJson: _bundleJson,
                  ),
                ],
              ),
              bottomNavigationBar: NavigationBar(
                selectedIndex: _tabIndex,
                onDestinationSelected: (idx) => setState(() => _tabIndex = idx),
                destinations: const [
                  NavigationDestination(
                    icon: Icon(Icons.account_balance_wallet_outlined),
                    label: 'Wallets & SSE',
                  ),
                  NavigationDestination(
                    icon: Icon(Icons.vpn_key_outlined),
                    label: 'Device Keys',
                  ),
                  NavigationDestination(
                    icon: Icon(Icons.cloud_upload_outlined),
                    label: 'Chunked Blobs',
                  ),
                  NavigationDestination(
                    icon: Icon(Icons.admin_panel_settings_outlined),
                    label: 'Admin & RBAC',
                  ),
                ],
              ),
            ),
    );
  }
}
