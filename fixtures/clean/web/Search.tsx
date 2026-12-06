export function Search({ name }: { name: string }) {
  return <label>Search <input aria-label={name} /></label>;
}
