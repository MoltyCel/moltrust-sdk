import { serve } from '@hono/node-server';
import { createApp } from './app.mjs';

const port = Number(process.env.PORT ?? 3000);
const authority = process.env.AUTHORITY ?? `localhost:${port}`;

serve({ fetch: createApp({ authority }).fetch, port }, () => {
  console.log(`Listening on http://localhost:${port}, agents sign for ${authority}`);
});
