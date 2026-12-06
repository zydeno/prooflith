{#if loading}
  <p>Loading</p>
{:else if error}
  <p>Error</p>
{:else if !items.length}
  <p>Empty</p>
{:else}
  <div>{#each items as item}<span>{item.name}</span>{/each}</div>
{/if}
