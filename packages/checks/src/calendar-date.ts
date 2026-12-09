/** Exactly the attestation schema's protocol_revision string: YYYY-MM-DD that is
 *  a real (proleptic Gregorian) date, as its format:"date" checks, for every year
 *  0000-9999. setUTCFullYear, not Date.UTC, which reads years 0-99 as 1900-1999.
 *  One definition, shared by the prober (which version header to send) and the
 *  attestation payload builder (which revisions may be signed). */
export function isCalendarDate(value: string): boolean {
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(value)) return false
  const [y, m, d] = value.split('-').map(Number) as [number, number, number]
  const date = new Date(0)
  date.setUTCFullYear(y, m - 1, d)
  return date.getUTCFullYear() === y && date.getUTCMonth() === m - 1 && date.getUTCDate() === d
}
