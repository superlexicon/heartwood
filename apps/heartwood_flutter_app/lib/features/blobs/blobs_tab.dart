import 'package:flutter/material.dart';

import '../../core/client/heartwood_repository.dart';

class ChunkedBlobsTab extends StatefulWidget {
  const ChunkedBlobsTab({
    super.key,
    required this.repository,
    required this.clusterHandle,
    required this.sessionHandle,
  });

  final HeartwoodRepository repository;
  final int clusterHandle;
  final int sessionHandle;

  @override
  State<ChunkedBlobsTab> createState() => _ChunkedBlobsTabState();
}

class _ChunkedBlobsTabState extends State<ChunkedBlobsTab> {
  final List<BlobUploadManifest> _uploads = [];
  bool _busy = false;
  String? _error;

  Future<void> _uploadSampleMultiChunkPdf() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      // Generate a 1.15 MiB deterministic payload uploaded in 512 KiB chunks (3 chunks)
      final bytes = List<int>.generate(1150000, (i) => i % 251);
      final manifest = await widget.repository.uploadChunkedBlob(
        clusterHandle: widget.clusterHandle,
        sessionHandle: widget.sessionHandle,
        bytes: bytes,
        mimeType: 'application/pdf',
        chunkSizeBytes: 512 * 1024,
      );
      if (mounted) {
        setState(() => _uploads.insert(0, manifest));
      }
    } catch (e) {
      if (mounted) setState(() => _error = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Encrypted KYC Documents & Selfies (<= 16 MiB Cap, <= 2 MiB Chunks)',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 8),
                const Text(
                  'Blobs are strictly capped at 16 MiB (sufficient for encrypted high-res passport/ID '
                  'scans, PDFs, and photo/OTP selfies while blocking multi-GB disk-exhaustion DoS) '
                  'and stream in BLAKE3-verified chunks (/blobs/upload/init -> PUT /{id}/{idx} -> /complete).',
                ),
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: _busy ? null : _uploadSampleMultiChunkPdf,
                  icon: const Icon(Icons.cloud_upload_outlined),
                  label: const Text(
                    'Stream 1.15 MiB Encrypted Document (3 x 512 KiB Chunks)',
                  ),
                ),
                if (_error != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    _error!,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                for (final m in _uploads)
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.insert_drive_file_outlined),
                    title: Text(
                      '${m.mimeType} • ${(m.totalSize / 1024).toStringAsFixed(1)} KiB (${m.uploadedChunks} chunks)',
                    ),
                    subtitle: Text(
                      'BLAKE3 blob_id: ${m.blobId}',
                      style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
