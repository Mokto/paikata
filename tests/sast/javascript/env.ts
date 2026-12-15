// ruleid: frontend-env-secret
const stripe = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;
// ruleid: frontend-env-secret
const supabase = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;
// ok: frontend-env-secret
const publishable = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;
// ok: frontend-env-secret
const server = process.env.STRIPE_SECRET_KEY;
export { stripe, supabase, publishable, server };
