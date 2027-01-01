import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/client/heartwood_repository.dart';

class WalletsAndSseTab extends StatefulWidget {
  const WalletsAndSseTab({
    super.key,
    required this.repository,
    required this.sessionHandle,
    required this.initialProfile,
  });

  final HeartwoodRepository repository;
  final int sessionHandle;
  final AccountProfile initialProfile;

  @override
  State<WalletsAndSseTab> createState() => _WalletsAndSseTabState();
}

class _WalletsAndSseTabState extends State<WalletsAndSseTab> {
  final _walletLabelCtrl = TextEditingController(text: 'Main Operating Wallet');
  final _walletMemoCtrl = TextEditingController(
    text: 'Client-side @e2ee wallet memo',
  );
  late final TextEditingController _vaultNoteCtrl;

  late AccountProfile _profile;
  List<WalletDoc> _wallets = const [];
  final List<DecryptedSseEvent> _sseEvents = [];
  StreamSubscription<DecryptedSseEvent>? _sseSub;
  int? _lastAckedLsn;
  String? _status;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _profile = widget.initialProfile;
    _vaultNoteCtrl = TextEditingController(text: _profile.privateVaultNote);
    _refreshAll();
    _startSse();
  }

  @override
  void dispose() {
    _sseSub?.cancel();
    _walletLabelCtrl.dispose();
    _walletMemoCtrl.dispose();
    _vaultNoteCtrl.dispose();
    super.dispose();
  }

  void _startSse() {
    _sseSub?.cancel();
    _sseSub = widget.repository
        .subscribeWalletSse(sessionHandle: widget.sessionHandle)
        .listen((ev) {
      if (!mounted) return;
      setState(() {
        _sseEvents.insert(0, ev);
        if (_sseEvents.length > 30) {
          _sseEvents.removeLast();
        }
      });
      if (ev.eventType == 'change') {
        _refreshWalletsOnly();
      }
    });
  }

  Future<void> _refreshWalletsOnly() async {
    try {
      final list = await widget.repository.listWallets(widget.sessionHandle);
      if (mounted) setState(() => _wallets = list);
    } catch (_) {}
  }

  Future<void> _refreshAll() async {
    try {
      final prof = await widget.repository.getMyProfile(widget.sessionHandle);
      final list = await widget.repository.listWallets(widget.sessionHandle);
      if (!mounted) return;
      setState(() {
        _profile = prof;
        _wallets = list;
      });
    } catch (e) {
      if (mounted) setState(() => _status = '$e');
    }
  }

  Future<void> _saveVaultNote() async {
    setState(() => _busy = true);
    try {
      final lsn = await widget.repository.updateVaultNote(
        sessionHandle: widget.sessionHandle,
        privateVaultNote: _vaultNoteCtrl.text.trim(),
      );
      await _refreshAll();
      if (mounted) {
        setState(() => _status = 'Updated user-only @e2ee note at LSN $lsn');
      }
    } catch (e) {
      if (mounted) setState(() => _status = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _createWallet() async {
    setState(() => _busy = true);
    try {
      await widget.repository.createWallet(
        sessionHandle: widget.sessionHandle,
        label: _walletLabelCtrl.text.trim(),
        memo: _walletMemoCtrl.text.trim(),
        initialBalanceCents: 50000,
      );
      await _refreshWalletsOnly();
    } catch (e) {
      if (mounted) setState(() => _status = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _mutateBalance(String walletId, bool credit, int cents) async {
    setState(() => _busy = true);
    try {
      if (credit) {
        await widget.repository.creditWallet(
          sessionHandle: widget.sessionHandle,
          walletId: walletId,
          amountCents: cents,
        );
      } else {
        await widget.repository.debitWallet(
          sessionHandle: widget.sessionHandle,
          walletId: walletId,
          amountCents: cents,
        );
      }
      await _refreshWalletsOnly();
    } catch (e) {
      if (mounted) setState(() => _status = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _ackSse(DecryptedSseEvent ev) async {
    try {
      await widget.repository.ackWalletSseEvent(
        sessionHandle: widget.sessionHandle,
        event: ev,
      );
      if (mounted) {
        setState(() {
          _lastAckedLsn = ev.lsn;
          _status = 'Committed durable SSE Proof-of-Delivery ACK at LSN ${ev.lsn}';
        });
      }
    } catch (e) {
      if (mounted) setState(() => _status = '$e');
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
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        'Decrypted Account Profile (${_profile.displayName} • ${_profile.email})',
                        style: Theme.of(context).textTheme.titleMedium,
                      ),
                    ),
                    Chip(label: Text('KYC: ${_profile.kycStatus}')),
                  ],
                ),
                const SizedBox(height: 8),
                Text('Tax ID (decrypted in Rust): ${_profile.taxId}'),
                Text(
                  'On-Server Ciphertext: ${_profile.taxIdCiphertext}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 11),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _vaultNoteCtrl,
                        decoration: const InputDecoration(
                          labelText: 'User-Only @e2ee Private Vault Note',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    FilledButton(
                      onPressed: _busy ? null : _saveVaultNote,
                      child: const Text('Update @e2ee Note'),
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
                  'Conflict-Free LEDGER Wallets (CREDIT / DEBIT + @e2ee Memo)',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _walletLabelCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Wallet Label',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: _walletMemoCtrl,
                        decoration: const InputDecoration(
                          labelText: '@e2ee Memo',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton.icon(
                      key: const Key('create_wallet_btn'),
                      onPressed: _busy ? null : _createWallet,
                      icon: const Icon(Icons.add),
                      label: const Text('Create (\$500)'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                for (final w in _wallets)
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text(
                      '${w.label} — \$${(w.balanceCents / 100).toStringAsFixed(2)}',
                      style: const TextStyle(fontWeight: FontWeight.bold),
                    ),
                    subtitle: Text('Decrypted @e2ee memo: ${w.memo}'),
                    trailing: Wrap(
                      spacing: 8,
                      children: [
                        OutlinedButton(
                          onPressed: _busy
                              ? null
                              : () => _mutateBalance(w.id, true, 25000),
                          child: const Text('+\$250 CREDIT'),
                        ),
                        OutlinedButton(
                          onPressed: _busy
                              ? null
                              : () => _mutateBalance(w.id, false, 10000),
                          child: const Text('-\$100 DEBIT'),
                        ),
                      ],
                    ),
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
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        'Live Encrypted PFS SSE Stream (GET /realtime/v1/my_wallets)',
                        style: Theme.of(context).textTheme.titleMedium,
                      ),
                    ),
                    if (_lastAckedLsn != null)
                      Chip(label: Text('Durable ACK LSN: $_lastAckedLsn')),
                  ],
                ),
                const SizedBox(height: 8),
                if (_sseEvents.isEmpty)
                  const Text('Waiting for encrypted SSE frames...')
                else
                  for (final ev in _sseEvents.take(8))
                    ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      leading: Icon(
                        ev.eventType == 'change'
                            ? Icons.bolt
                            : ev.eventType == 'frozen' ||
                                    ev.eventType == 'revoked'
                                ? Icons.gpp_bad
                                : Icons.check_circle_outline,
                      ),
                      title: Text(
                        'event: ${ev.eventType} • LSN ${ev.lsn} • ${ev.servedByEndpoint}',
                      ),
                      subtitle: Text(
                        ev.payload.toString(),
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 11,
                        ),
                      ),
                      trailing: ev.lsn > 0
                          ? TextButton(
                              onPressed: () => _ackSse(ev),
                              child: const Text('ACK LSN'),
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
