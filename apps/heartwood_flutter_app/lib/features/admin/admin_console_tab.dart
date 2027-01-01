import 'package:flutter/material.dart';

import '../../core/client/heartwood_repository.dart';

class AdminConsoleTab extends StatefulWidget {
  const AdminConsoleTab({
    super.key,
    required this.repository,
    required this.clusterHandle,
    this.bundleJson,
  });

  final HeartwoodRepository repository;
  final int clusterHandle;
  final Map<String, dynamic>? bundleJson;

  @override
  State<AdminConsoleTab> createState() => _AdminConsoleTabState();
}

class _AdminConsoleTabState extends State<AdminConsoleTab> {
  late final TextEditingController _adminIdCtrl;
  late final TextEditingController _adminSeedCtrl;
  late final TextEditingController _sa2SeedCtrl;
  final _reasonCtrl = TextEditingController(
    text: 'Regulatory KYC verification ticket #1042',
  );

  AdminSessionInfo? _activeAdmin;
  List<AccountProfile> _kycQueue = const [];
  final Map<String, AdminDecryptionReceipt> _decryptedByAccount = {};
  List<Map<String, dynamic>> _auditLog = const [];
  String? _status;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _adminIdCtrl = TextEditingController(
      text: widget.bundleJson?['demo_kyc_bob_admin_id']?.toString() ?? 'kyc_bob',
    );
    _adminSeedCtrl = TextEditingController(
      text: widget.bundleJson?['demo_kyc_bob_seed_hex']?.toString() ?? '',
    );
    _sa2SeedCtrl = TextEditingController(
      text: widget.bundleJson?['demo_superadmin_2_seed_hex']?.toString() ?? '',
    );
  }

  @override
  void dispose() {
    _adminIdCtrl.dispose();
    _adminSeedCtrl.dispose();
    _sa2SeedCtrl.dispose();
    _reasonCtrl.dispose();
    super.dispose();
  }

  void _fillDemoPreset(bool superadmin) {
    final b = widget.bundleJson;
    if (b == null) return;
    setState(() {
      if (superadmin) {
        _adminIdCtrl.text = 'superadmin-1';
        _adminSeedCtrl.text = b['demo_superadmin_1_seed_hex']?.toString() ?? '';
      } else {
        _adminIdCtrl.text = b['demo_kyc_bob_admin_id']?.toString() ?? 'kyc_bob';
        _adminSeedCtrl.text = b['demo_kyc_bob_seed_hex']?.toString() ?? '';
      }
    });
  }

  Future<void> _signInAdmin() async {
    setState(() => _busy = true);
    try {
      final adm = await widget.repository.adminLogin(
        clusterHandle: widget.clusterHandle,
        adminId: _adminIdCtrl.text.trim(),
        adminSeedHex: _adminSeedCtrl.text.trim(),
      );
      final queue = await widget.repository.adminFetchKycQueue(adm.adminHandle);
      setState(() {
        _activeAdmin = adm;
        _kycQueue = queue;
        _status =
            'Signed in as ${adm.adminId} on Unified Single Port (1-of-Admin Ed25519 headers active)';
      });
    } catch (e) {
      setState(() => _status = 'Admin login failed: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _decryptTaxId(AccountProfile acc) async {
    final adm = _activeAdmin;
    if (adm == null) return;
    setState(() => _busy = true);
    try {
      final rec = await widget.repository.adminDecryptAccountScope(
        adminHandle: adm.adminHandle,
        targetAccount: acc,
        reason: _reasonCtrl.text.trim(),
      );
      setState(() {
        _decryptedByAccount[acc.id] = rec;
        _status =
            'Decrypted tax_id via ${rec.hopMode} (Audit LSN ${rec.auditLsn}; user-only vault note blocked: ${rec.privateVaultNoteBlocked})';
      });
    } catch (e) {
      setState(() => _status = 'Decrypt-grant rejected: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _approveKyc(AccountProfile acc) async {
    final adm = _activeAdmin;
    if (adm == null) return;
    setState(() => _busy = true);
    try {
      final lsn = await widget.repository.adminApproveKyc(
        adminHandle: adm.adminHandle,
        accountId: acc.id,
      );
      final queue = await widget.repository.adminFetchKycQueue(adm.adminHandle);
      setState(() {
        _kycQueue = queue;
        _status = 'KYC APPROVED by ${adm.adminId} at LSN $lsn';
      });
    } catch (e) {
      setState(() => _status = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _loadAuditLog() async {
    final adm = _activeAdmin;
    if (adm == null) return;
    setState(() => _busy = true);
    try {
      final entries =
          await widget.repository.adminFetchDecryptionAudit(adm.adminHandle);
      setState(() {
        _auditLog = entries;
        _status = 'Loaded ${entries.length} immutable WORM decryption audit records';
      });
    } catch (e) {
      setState(() => _status = 'Audit read rejected (requires superadmin / e2ee:audit:read): $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _freezeAndUnfreeze2Of3(AccountProfile acc) async {
    final adm = _activeAdmin;
    if (adm == null) return;
    setState(() => _busy = true);
    try {
      final fzLsn = await widget.repository.adminEmergencyFreezeAccount(
        adminHandle: adm.adminHandle,
        accountId: acc.id,
        reason: '1-of-Admin emergency freeze test',
      );
      final sa2 = await widget.repository.adminLogin(
        clusterHandle: widget.clusterHandle,
        adminId: 'superadmin-2',
        adminSeedHex: _sa2SeedCtrl.text.trim(),
      );
      final ufzLsn = await widget.repository.superadminUnfreezeAccount2Of3(
        superadminHandle1: adm.adminHandle,
        superadminHandle2: sa2.adminHandle,
        accountId: acc.id,
        reason: '2-of-3 M-of-N co-signed unfreeze',
      );
      setState(() {
        _status =
            '1-of-Admin Freeze committed at LSN $fzLsn -> 2-of-3 Superadmin Unfreeze committed at LSN $ufzLsn';
      });
    } catch (e) {
      setState(() => _status = 'Freeze/Unfreeze governance error: $e');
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
                color: _status!.contains('failed') ||
                        _status!.contains('rejected') ||
                        _status!.contains('error')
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
                Text(
                  'Unified-Port Multi-Role Admin & M-of-N Superadmin Console',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 8),
                if (widget.bundleJson != null)
                  Wrap(
                    spacing: 8,
                    children: [
                      ActionChip(
                        label: const Text('Preset: kyc_bob (1-of-Admin Sub-Role)'),
                        onPressed: () => _fillDemoPreset(false),
                      ),
                      ActionChip(
                        label: const Text('Preset: superadmin-1 (2-Hop + M-of-N)'),
                        onPressed: () => _fillDemoPreset(true),
                      ),
                    ],
                  ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _adminIdCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Admin ID (x-hw-admin-id)',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      flex: 2,
                      child: TextField(
                        controller: _adminSeedCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Admin Ed25519 Seed Hex (held in Rust RAM)',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton(
                      onPressed: _busy ? null : _signInAdmin,
                      child: const Text('Admin Sign In'),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _reasonCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Mandatory Audit Reason for @e2ee Decrypt-Grant',
                    border: OutlineInputBorder(),
                  ),
                ),
              ],
            ),
          ),
        ),
        if (_activeAdmin != null) ...[
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          'KYC Queue (1-of-Admin Operational — zero M-of-N needed to decrypt/approve)',
                          style: Theme.of(context).textTheme.titleMedium,
                        ),
                      ),
                      OutlinedButton.icon(
                        onPressed: _busy ? null : _loadAuditLog,
                        icon: const Icon(Icons.fact_check_outlined),
                        label: const Text('Load Decryption Audit'),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  for (final acc in _kycQueue)
                    Card(
                      margin: const EdgeInsets.only(bottom: 8),
                      child: Padding(
                        padding: const EdgeInsets.all(12),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              '${acc.displayName} (${acc.email}) • Status: ${acc.kycStatus}'
                              '${acc.reviewedBy != null ? " (by ${acc.reviewedBy})" : ""}',
                              style: const TextStyle(fontWeight: FontWeight.bold),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              'Raw server tax_id: ${acc.taxIdCiphertext}',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 11,
                              ),
                            ),
                            if (_decryptedByAccount.containsKey(acc.id)) ...[
                              const SizedBox(height: 6),
                              Text(
                                'Decrypted tax_id: ${_decryptedByAccount[acc.id]!.decryptedTaxId} '
                                '(${_decryptedByAccount[acc.id]!.hopMode}, Audit LSN ${_decryptedByAccount[acc.id]!.auditLsn})',
                                style: TextStyle(
                                  color: Theme.of(context).colorScheme.primary,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ],
                            const SizedBox(height: 8),
                            Wrap(
                              spacing: 8,
                              children: [
                                FilledButton.tonal(
                                  onPressed:
                                      _busy ? null : () => _decryptTaxId(acc),
                                  child: const Text('1-of-Admin Decrypt tax_id'),
                                ),
                                OutlinedButton(
                                  onPressed:
                                      _busy ? null : () => _approveKyc(acc),
                                  child: const Text('Approve KYC'),
                                ),
                                if (_activeAdmin!.adminId.startsWith('superadmin'))
                                  OutlinedButton(
                                    onPressed: _busy
                                        ? null
                                        : () => _freezeAndUnfreeze2Of3(acc),
                                    child: const Text(
                                      'Demo 1-of-Admin Freeze + 2-of-3 Unfreeze',
                                    ),
                                  ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    ),
                  if (_auditLog.isNotEmpty) ...[
                    const Divider(),
                    Text(
                      'SPACE_DECRYPTION_AUDIT (WORM Log)',
                      style: Theme.of(context).textTheme.titleSmall,
                    ),
                    for (final entry in _auditLog)
                      Text(
                        'LSN ${entry['lsn']} • admin=${entry['admin_id']} • scope=${entry['scope_id']} • outcome=${entry['outcome']} • reason="${entry['reason']}"',
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 11,
                        ),
                      ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ],
    );
  }
}
