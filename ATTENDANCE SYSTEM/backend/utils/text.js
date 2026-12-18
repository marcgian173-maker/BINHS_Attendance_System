// Utility module: provides shared helper functions used across the backend.
// Runs the to title case operation.
function toTitleCase(value) {
  if (value === undefined || value === null) return '';
  const cleaned = String(value).trim().replace(/\s+/g, ' ');
  if (!cleaned) return '';
  return cleaned
    .split(' ')
    .map((word) =>
      word
        .split('-')
        .map((part) => (part ? part.charAt(0).toUpperCase() + part.slice(1).toLowerCase() : ''))
        .join('-')
    )
    .join(' ');
}

module.exports = {
  toTitleCase,
};
