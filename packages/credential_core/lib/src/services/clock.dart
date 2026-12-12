/// Supplies the current time to code that creates or validates timestamps.
abstract interface class Clock {
  DateTime now();
}

/// Clock implementation that reads the device or host system time.
class SystemClock implements Clock {
  const SystemClock();

  @override
  DateTime now() => DateTime.now().toUtc();
}
