// CANARY-CODE-7f3a: the fold tally helpers

/** Count how many times each value occurs */
export function countBy(values) {
  const counts = new Map();

  for (const value of values) {
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }

  return counts;
}

/** Sum a list of numbers, treating an empty list as zero */
export function total(numbers) {
  return numbers.reduce((sum, n) => sum + n, 0);
}

/** The value that occurs most often, or undefined for an empty list */
export function topValue(values) {
  let best;
  let bestCount = 0;

  for (const [value, count] of countBy(values)) {
    if (count > bestCount) {
      best = value;
      bestCount = count;
    }
  }

  return best;
}
