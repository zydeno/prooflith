export function List({ items }) {
  return <section>{items.map(item => <span key={item.id}>{item.name}</span>)}</section>;
}
