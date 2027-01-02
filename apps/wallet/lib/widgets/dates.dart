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
