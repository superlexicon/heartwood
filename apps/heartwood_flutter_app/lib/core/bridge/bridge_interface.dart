abstract interface class HeartwoodPlatformBridge {
  Future<Map<String, dynamic>> invoke(Map<String, dynamic> request);
  Future<String> generateHardwareKey32Hex();
}
