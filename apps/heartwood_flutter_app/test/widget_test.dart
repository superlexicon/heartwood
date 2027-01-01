import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:heartwood_flutter_app/core/bridge/heartwood_bridge.dart';
import 'package:heartwood_flutter_app/core/client/heartwood_repository.dart';
import 'package:heartwood_flutter_app/core/keystore/hardware_keystore_service.dart';
import 'package:heartwood_flutter_app/main.dart';

void main() {
  testWidgets('AuthScreen renders PFS connection and Dual-Key registration UI',
      (WidgetTester tester) async {
    final repo = HeartwoodRepository(
      bridge: HeartwoodCoreBridge(),
      keystore: InMemoryKeystoreVault(),
    );
    await tester.pumpWidget(HeartwoodReferenceApp(repository: repo));

    expect(
      find.text('Heartwood • Flutter UI + Rust Crypto Core'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('connect_cluster_btn')), findsOneWidget);
    expect(find.byKey(const Key('register_submit_btn')), findsOneWidget);
  });
}
