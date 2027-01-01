# WhatsApp Cloud API setup — SAFETY OFFICER GUIDE

This flow keeps the identity decision with the administrator. The employee never receives an activation code until the administrator presses **Approve** on the WhatsApp request. Pressing **Reject** invalidates the pending code.

## 1. Create two approved Utility templates

Create and submit the following templates in WhatsApp Manager. Use the same language configured in Supabase.

### Administrator approval request

- Template name: `hse_activation_approval`
- Language: `English (US) — en_US`
- Body:

```text
New SAFETY OFFICER GUIDE account request.

Employee name: {{1}}
Employee ID: {{2}}
Contact mobile: {{3}}

Please verify the employee's identity before deciding.
```

- Add two **Quick Reply** buttons in this exact order:
  1. `Approve`
  2. `Reject`

The function supplies a unique, single-use payload for each button when sending every request. Do not hard-code a payload in the template.

### Employee activation code

- Template name: `hse_activation_code`
- Language: `English (US) — en_US`
- Body:

```text
Your SAFETY OFFICER GUIDE registration request has been approved.

Your one-time activation code is: {{1}}
Validity: {{2}}

Use this code once to create your account. Do not share it with anyone.
```

Both templates must be approved before production use. The activation-code template is sent only after the administrator's Approve button is received and validated.

## 2. Configure Supabase Edge Function secrets

Set these secrets for the `hse-identity` Edge Function only:

- `WHATSAPP_ACCESS_TOKEN` — server-side system-user access token.
- `WHATSAPP_PHONE_NUMBER_ID` — sending number's Phone Number ID, not the visible phone number.
- `WHATSAPP_ADMIN_TO` — `966559860900` (digits only).
- `WHATSAPP_ADMIN_TEMPLATE_NAME` — `hse_activation_approval`.
- `WHATSAPP_EMPLOYEE_TEMPLATE_NAME` — `hse_activation_code`.
- `WHATSAPP_TEMPLATE_LANGUAGE` — `en_US`.
- `WHATSAPP_API_VERSION` — a Graph API version supported by the Meta app.
- `WHATSAPP_APP_SECRET` — the Meta app secret, used to validate webhook signatures.
- `WHATSAPP_WEBHOOK_VERIFY_TOKEN` — a new random secret of at least 20 characters.
- `WHATSAPP_ACTIVATION_ENCRYPTION_KEY` — 32 cryptographically random bytes encoded as Base64URL. Keep this secret safe; it encrypts the short-lived activation code until the decision arrives.
- Existing `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and `CLOUDFLARE_TURNSTILE_SECRET_KEY` remain server-side secrets.

Never put access tokens, the Meta app secret, the encryption key, or the service-role key in browser files, GitHub, screenshots, or chat messages.

## 3. Configure the Meta webhook

Use this callback URL:

```text
https://<YOUR-SUPABASE-PROJECT-REF>.supabase.co/functions/v1/hse-identity
```

Enter the exact value of `WHATSAPP_WEBHOOK_VERIFY_TOKEN` as the Meta Verify Token, then subscribe the WhatsApp webhook to the `messages` field. The endpoint verifies incoming POST requests with `X-Hub-Signature-256` and accepts approval buttons only when the signed event comes from `966559860900`.

The function's public gateway setting is disabled for JWT verification so Meta can reach the webhook; protected admin actions still validate the Supabase user token and administrator role inside the function.

## 4. Apply the database update

Run the updated `supabase-employee-security.sql` in the Supabase SQL Editor after the existing schema and security scripts. It creates a private activation-request table and three service-role-only database functions. The table uses RLS and stores button-token hashes plus an AES-GCM encrypted activation code; it does not store the raw approval/rejection tokens or expose the code to the public browser.

Do not deploy the Edge Function or apply the SQL until the required Meta templates, webhook and secrets are ready.

## 5. Activation flow

1. Employee enters full name, approved Employee ID and their own Saudi mobile, then completes Turnstile.
2. The server checks the allowlist, rate limit and CAPTCHA. It creates a one-time code valid for 24 hours, but keeps it encrypted and does not send it to the employee or administrator.
3. WhatsApp sends the administrator the employee's name, ID and submitted mobile with **Approve** and **Reject** buttons.
4. The administrator verifies the employee's identity manually.
5. **Approve:** the signed WhatsApp callback is checked, the sender is matched to the configured administrator number, and the one-time code is sent to the employee's submitted mobile using the approved employee template.
6. **Reject:** the request is closed and the pending activation code is invalidated.
7. Employee completes registration using the code and a password.

The decision tokens are unique and single-use. Repeated or expired button callbacks cannot approve the same request again.
