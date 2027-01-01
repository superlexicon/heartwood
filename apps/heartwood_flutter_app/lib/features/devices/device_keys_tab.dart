import 'package:flutter/material.dart';

import '../../core/client/heartwood_repository.dart';
import '../../core/keystore/hardware_keystore_service.dart';

class DeviceKeysTab extends StatefulWidget {
  const DeviceKeysTab({
    super.key,
    required this.repository,
    required this.platform,
    required this.accountId,
    required this.currentKeyId,
    required this.sessionHandle,
    required this.initialKeys,
  });

  final HeartwoodRepository repository;
  final String platform;
  final String accountId;
  final String currentKeyId;
  final int sessionHandle;
  final List<DeviceKeyRecord> initialKeys;

  @override
  State<DeviceKeysTab> createState() => _DeviceKeysTabState();
}

class _DeviceKeysTabState extends State<DeviceKeysTab> {
  final _pairKeyIdCtrl = TextEditingController(text: 'ipad-pro-secondary');
  final _pairLabelCtrl = TextEditingController(text: 'Secondary Tablet');
  late List<DeviceKeyRecord> _keys;
  bool _busy = false;
  String? _status;

  @override
  void initState() {
    super.initState();
    _keys = widget.initialKeys;
  }

  @override
  void dispose() {
    _pairKeyIdCtrl.dispose();
    _pairLabelCtrl.dispose();
    super.dispose();
  }

  Future<void> _refreshKeys() async {
    final list = await widget.repository.listDeviceKeys(widget.sessionHandle);
    if (mounted) setState(() => _keys = list);
  }

  Future<void> _simulateSecondaryDevicePairing() async {
    setState(() => _busy = true);
    try {
      // Secondary device generates its own seed in its own OS Keystore and shares ONLY public keys
      final secondaryKeystore = InMemoryKeystoreVault();
      final bundle = await widget.repository.prepareSecondaryDevicePairing(
        platform: widget.platform,
        accountId: widget.accountId,
        newKeyId: _pairKeyIdCtrl.text.trim(),
        secondaryKeystore: secondaryKeystore,
      );
      // Primary device wraps UDK to secondary device's X25519 pubkey (`hw_udk_x25519_v1:...`)
      final lsn = await widget.repository.approveDevicePairing(
        sessionHandle: widget.sessionHandle,
        bundle: bundle,
        label: _pairLabelCtrl.text.trim(),
      );
      await _refreshKeys();
      if (mounted) {
        setState(() {
          _status =
              'Paired ${bundle.newKeyId} via X25519 keybox at LSN $lsn (zero private keys transmitted)';
        });
      }
    } catch (e) {
      if (mounted) setState(() => _status = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _revokeKey(String keyId) async {
    setState(() => _busy = true);
    try {
      final lsn = await widget.repository.revokeDeviceKey(
        sessionHandle: widget.sessionHandle,
        revokeKeyId: keyId,
      );
      await _refreshKeys();
      if (mounted) {
        setState(() => _status = 'Revoked $keyId at LSN $lsn (SSE kill-switch fired)');
      }
    } catch (e) {
      if (mounted) setState(() => _status = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        if (_status != null)
          Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: Text(
              _status!,
              style: TextStyle(
                color: Theme.of(context).colorScheme.primary,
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
                Text(
                  'Pair Secondary Device (X25519 UDK Keybox — POST /auth/v1/keys/add)',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _pairKeyIdCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Secondary Key ID',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: _pairLabelCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Device Label',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton.icon(
                      onPressed:
                          _busy ? null : _simulateSecondaryDevicePairing,
                      icon: const Icon(Icons.phonelink_setup),
                      label: const Text('Pair via X25519'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Registered Account Public Keys (GET /auth/v1/keys)',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 8),
                for (final k in _keys)
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    leading: Icon(
                      k.keyRole == 'recovery'
                          ? Icons.shield
                          : Icons.devices_other,
                    ),
                    title: Text(
                      '${k.keyId} (${k.keyRole})${k.keyId == widget.currentKeyId ? " • THIS DEVICE" : ""}',
                    ),
                    subtitle: Text(
                      '${k.pubkeyHex.substring(0, 24)}... • ${k.isActive ? "ACTIVE" : "REVOKED"}',
                      style: const TextStyle(fontFamily: 'monospace'),
                    ),
                    trailing: (k.isActive &&
                            k.keyRole == 'device' &&
                            k.keyId != widget.currentKeyId)
                        ? TextButton(
                            onPressed: _busy ? null : () => _revokeKey(k.keyId),
                            child: const Text('Revoke'),
                          )
                        : null,
                  ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
