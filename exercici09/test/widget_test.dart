import 'package:flutter_test/flutter_test.dart';
import 'package:exercici09/main.dart';

void main() {
  testWidgets('App renders correctly', (WidgetTester tester) async {
    await tester.pumpWidget(const CipherApp());
    expect(find.text('Cipher Tool'), findsOneWidget);
    expect(find.text('Encriptar'), findsOneWidget);
    expect(find.text('Desencriptar'), findsOneWidget);
  });
}
