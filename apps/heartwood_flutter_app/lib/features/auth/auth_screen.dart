import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../core/client/heartwood_repository.dart';

class AuthScreen extends StatefulWidget {
  const AuthScreen({
    super.key,
    required this.repository,
    required this.onAuthenticated,
    this.initialBundleJson,
  });

  final HeartwoodRepository repository;
  final void Function(
    ClusterSessionInfo cluster,
    LoginSessionInfo session,
    Map<String, dynamic>? rawBundle,
  ) onAuthenticated;
  final Map<String, dynamic>? initialBundleJson;

  @override
  State<AuthScreen> createState() => _AuthScreenState();
}

class _AuthScreenState extends State<AuthScreen> {
  final _bundleCtrl = TextEditingController();
  final _emailCtrl = TextEditingController(text: 'alice@heartwood.io');
  final _nameCtrl = TextEditingController(text: 'Alice Tan');
  final _taxIdCtrl = TextEditingController(text: 'SG-NRIC-S8812345Z');
  final _vaultNoteCtrl = TextEditingController(
    text: 'Private user-only @e2ee note (not even superadmin can decrypt)',
  );
  final _deviceKeyIdCtrl = TextEditingController(text: 'macbook-pro');
  final _recoveryKitCtrl = TextEditingController();
  final _newRecoveryDeviceCtrl = TextEditingController(text: 'replacement-device');
  final _revokeOldDeviceCtrl = TextEditingController(text: 'macbook-pro');

  ClusterSessionInfo? _cluster;
  Map<String, dynamic>? _parsedBundle;
  bool _busy = false;
  String? _statusMessage;
  int _authModeIndex = 0; // 0 = Register, 1 = Vault Login, 2 = Recovery Kit

  @override
  void initState() {
    super.initState();
    if (widget.initialBundleJson != null) {
      _parsedBundle = widget.initialBundleJson;
      _bundleCtrl.text =
          const JsonEncoder.withIndent('  ').convert(widget.initialBundleJson);
    }
  }

  @override
  void dispose() {
    _bundleCtrl.dispose();
    _emailCtrl.dispose();
    _nameCtrl.dispose();
    _taxIdCtrl.dispose();
    _vaultNoteCtrl.dispose();
    _deviceKeyIdCtrl.dispose();
    _recoveryKitCtrl.dispose();
    _newRecoveryDeviceCtrl.dispose();
    _revokeOldDeviceCtrl.dispose();
    super.dispose();
  }

  Future<void> _connectCluster() async {
    setState(() {
      _busy = true;
      _statusMessage = null;
    });
    try {
      final raw = jsonDecode(_bundleCtrl.text.trim()) as Map<String, dynamic>;
      final cfg = ClusterConnectionConfig.fromBundleJson(raw);
      final info = await widget.repository.connectCluster(cfg);
      setState(() {
        _parsedBundle = raw;
        _cluster = info;
        _statusMessage =
            'PFS X25519+Ed25519 session established with Node ${info.handshakeNodeId} (${info.endpointCount} load-balanced endpoints)';
      });
    } catch (e) {
      setState(() => _statusMessage = 'Cluster connect failed: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _registerDualKey() async {
    final cluster = _cluster;
    if (cluster == null) return;
    setState(() {
      _busy = true;
      _statusMessage = null;
    });
    try {
      final receipt = await widget.repository.registerDualKeyAccount(
        clusterHandle: cluster.clusterHandle,
        email: _emailCtrl.text.trim(),
        displayName: _nameCtrl.text.trim(),
        taxId: _taxIdCtrl.text.trim(),
        privateVaultNote: _vaultNoteCtrl.text.trim(),
        deviceKeyId: _deviceKeyIdCtrl.text.trim(),
      );
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => AlertDialog(
          title: const Text('Save Your Offline Paper Recovery Kit'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Heartwood uses Dual-Key self-custody (zero SMS/email takeover risk). '
                'Your device key is sealed in the OS Hardware Keystore; back up this '
                '2nd recovery key offline now:',
              ),
              const SizedBox(height: 12),
              SelectableText(
                receipt.recoveryBackupKit,
                key: const Key('recovery_kit_selectable'),
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () {
                Clipboard.setData(
                  ClipboardData(text: receipt.recoveryBackupKit),
                );
              },
              child: const Text('Copy Kit'),
            ),
            FilledButton(
              key: const Key('confirm_recovery_backup_btn'),
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('I Saved My Recovery Kit'),
            ),
          ],
        ),
      );

      // Immediately hydrate full login session via the newly sealed vault
      await widget.repository.logoutSession(receipt.sessionHandle);
      final session =
          await widget.repository.loginWithStoredVault(cluster.clusterHandle);
      widget.onAuthenticated(cluster, session, _parsedBundle);
    } catch (e) {
      setState(() => _statusMessage = 'Registration failed: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _unlockStoredVault() async {
    final cluster = _cluster;
    if (cluster == null) return;
    setState(() {
      _busy = true;
      _statusMessage = null;
    });
    try {
      final session =
          await widget.repository.loginWithStoredVault(cluster.clusterHandle);
      widget.onAuthenticated(cluster, session, _parsedBundle);
    } catch (e) {
      setState(() => _statusMessage = 'Vault unlock failed: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _recoverWithKit() async {
    final cluster = _cluster;
    if (cluster == null) return;
    setState(() {
      _busy = true;
      _statusMessage = null;
    });
    try {
      final revokeId = _revokeOldDeviceCtrl.text.trim();
      final session = await widget.repository.recoverAccountWithBackupKit(
        clusterHandle: cluster.clusterHandle,
        recoveryBackupKit: _recoveryKitCtrl.text.trim(),
        newDeviceKeyId: _newRecoveryDeviceCtrl.text.trim(),
        revokeOldKeyId: revokeId.isEmpty ? null : revokeId,
      );
      widget.onAuthenticated(cluster, session, _parsedBundle);
    } catch (e) {
      setState(() => _statusMessage = 'Recovery failed: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final connected = _cluster != null;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Heartwood • Flutter UI + Rust Crypto Core'),
      ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 760),
          child: ListView(
            padding: const EdgeInsets.all(20),
            children: [
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '1. Connect to 5-Node Unified-Port HTTPS Cluster (PFS Handshake)',
                        style: Theme.of(context).textTheme.titleMedium,
                      ),
                      const SizedBox(height: 8),
                      TextField(
                        key: const Key('cluster_bundle_input'),
                        controller: _bundleCtrl,
                        maxLines: 5,
                        decoration: const InputDecoration(
                          border: OutlineInputBorder(),
                          labelText:
                              'Paste showcase_connection.json (from `cargo run -p reference-hws-showcase`)',
                        ),
                      ),
                      const SizedBox(height: 10),
                      Row(
                        children: [
                          FilledButton.icon(
                            key: const Key('connect_cluster_btn'),
                            onPressed: _busy ? null : _connectCluster,
                            icon: const Icon(Icons.shield_outlined),
                            label: Text(
                              connected
                                  ? 'Reconnect PFS Session'
                                  : 'Establish PFS Session',
                            ),
                          ),
                          const SizedBox(width: 12),
                          if (connected)
                            Chip(
                              avatar: const Icon(Icons.verified, size: 18),
                              label: Text(
                                'Node ${_cluster!.handshakeNodeId} • ${_cluster!.endpointCount} peers',
                              ),
                            ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 16),
              if (_statusMessage != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: Text(
                    _statusMessage!,
                    key: const Key('auth_status_banner'),
                    style: TextStyle(
                      color: _statusMessage!.contains('failed')
                          ? Theme.of(context).colorScheme.error
                          : Theme.of(context).colorScheme.primary,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      SegmentedButton<int>(
                        segments: const [
                          ButtonSegment(
                            value: 0,
                            label: Text('Dual-Key Register'),
                            icon: Icon(Icons.person_add_alt_1),
                          ),
                          ButtonSegment(
                            value: 1,
                            label: Text('Vault Login'),
                            icon: Icon(Icons.fingerprint),
                          ),
                          ButtonSegment(
                            value: 2,
                            label: Text('Paper Kit Recovery'),
                            icon: Icon(Icons.restore_page_outlined),
                          ),
                        ],
                        selected: {_authModeIndex},
                        onSelectionChanged: (s) =>
                            setState(() => _authModeIndex = s.first),
                      ),
                      const SizedBox(height: 16),
                      if (_authModeIndex == 0) ...[
                        TextField(
                          key: const Key('reg_email_input'),
                          controller: _emailCtrl,
                          decoration: const InputDecoration(
                            labelText: 'Email (@unique @validate(email))',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          key: const Key('reg_name_input'),
                          controller: _nameCtrl,
                          decoration: const InputDecoration(
                            labelText: 'Display Name',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          key: const Key('reg_tax_id_input'),
                          controller: _taxIdCtrl,
                          decoration: const InputDecoration(
                            labelText:
                                'Tax ID (@e2ee(decrypt_by: [kyc_admin]) — compartmentalized scope)',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          key: const Key('reg_vault_note_input'),
                          controller: _vaultNoteCtrl,
                          decoration: const InputDecoration(
                            labelText:
                                'Private Vault Note (bare @e2ee — strictly user-only)',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          key: const Key('reg_device_id_input'),
                          controller: _deviceKeyIdCtrl,
                          decoration: const InputDecoration(
                            labelText: 'This Device Key ID',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 14),
                        FilledButton.icon(
                          key: const Key('register_submit_btn'),
                          onPressed:
                              (!connected || _busy) ? null : _registerDualKey,
                          icon: const Icon(Icons.key),
                          label: const Text(
                            'Generate Dual Keys in Rust & Register Account',
                          ),
                        ),
                      ] else if (_authModeIndex == 1) ...[
                        const Text(
                          'Unseals hw_client_vault_v1 using your OS Hardware Keystore wrapping key, '
                          'authenticates via Ed25519-signed GET /auth/v1/keys, and unwraps your '
                          'UserDataKey inside Rust RAM without exposing private keys to Dart.',
                        ),
                        const SizedBox(height: 14),
                        FilledButton.icon(
                          key: const Key('vault_login_btn'),
                          onPressed: (!connected || _busy)
                              ? null
                              : _unlockStoredVault,
                          icon: const Icon(Icons.lock_open),
                          label: const Text('Unlock Hardware Vault & Sign In'),
                        ),
                      ] else ...[
                        TextField(
                          controller: _recoveryKitCtrl,
                          decoration: const InputDecoration(
                            labelText:
                                'Offline Recovery Kit (hw_recovery_kit_v1:...)',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          controller: _newRecoveryDeviceCtrl,
                          decoration: const InputDecoration(
                            labelText: 'New Replacement Device Key ID',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          controller: _revokeOldDeviceCtrl,
                          decoration: const InputDecoration(
                            labelText:
                                'Lost Device Key ID to Revoke (optional)',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 14),
                        FilledButton.icon(
                          onPressed:
                              (!connected || _busy) ? null : _recoverWithKit,
                          icon: const Icon(Icons.security_update_good),
                          label: const Text(
                            'Recover Account & Rotate Device Key',
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
