export function formatTimestamp(timestamp: number, timezone: 'utc' | 'local', includeDate = true) {
  return new Intl.DateTimeFormat('en-GB', {
    ...(includeDate ? { year: 'numeric', month: 'short', day: '2-digit' } : {}),
    hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
    ...(timezone === 'utc' ? { timeZone: 'UTC' } : {}),
    timeZoneName: 'short',
  }).format(timestamp)
}
