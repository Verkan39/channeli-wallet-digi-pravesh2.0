/// Short, locale-free dates in the wireframes' style.
const _months = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

/// `12 Dec 2026`
String formatDate(DateTime t) => '${t.day} ${_months[t.month - 1]} ${t.year}';

/// `14:05`
String formatTime(DateTime t) =>
    '${t.hour.toString().padLeft(2, '0')}:${t.minute.toString().padLeft(2, '0')}';

/// `2 Jan at 14:05`, with the year only when it is not [now]'s.
String formatDateTime(DateTime t, {DateTime? now}) {
  final sameYear = t.year == (now ?? DateTime.now()).year;
  final date = sameYear ? '${t.day} ${_months[t.month - 1]}' : formatDate(t);
  return '$date at ${formatTime(t)}';
}

/// `today, 09:42`, `yesterday, 18:10`, or `3 Jan, 09:42`.
String formatUpdated(DateTime t, {required DateTime now}) {
  final local = t.toLocal();
  final n = now.toLocal();
  final today = DateTime(n.year, n.month, n.day);
  final day = DateTime(local.year, local.month, local.day);
  final time = formatTime(local);
  if (day == today) return 'today, $time';
  if (day == today.subtract(const Duration(days: 1))) return 'yesterday, $time';
  final sameYear = local.year == n.year;
  final date = sameYear
      ? '${local.day} ${_months[local.month - 1]}'
      : formatDate(local);
  return '$date, $time';
}
