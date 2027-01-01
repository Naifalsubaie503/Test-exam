# WhatsApp Cloud API setup — SAFETY OFFICER GUIDE

This integration sends the one-time activation code to the employee's WhatsApp number after the employee explicitly agrees on the registration page. It also sends a separate notification with full details to the administrator. The activation code is never returned to the public browser.

## Meta WhatsApp message template

Create and submit a **Utility** template in WhatsApp Manager:

Create and submit two **Utility** templates:

### Administrator notification

- Template name: `hse_activation_notice`
- Language: `English (US) — en_US`
- Body (five placeholders, in this order):

```text
New employee activation request.

Employee name: {{1}}
Employee ID: {{2}}
Contact mobile: {{3}}
One-time activation code: {{4}}
Validity: {{5}}
```

### Employee activation message

- Template name: `hse_activation_employee`
- Language: `English (US) — en_US`
- Body (four placeholders, in this order):

```text
Hello {{1}},

Your SAFETY OFFICER GUIDE account activation code is: {{3}}
Employee ID: {{2}}
This code expires in {{4}} and can only be used once.

Use this code on the employee registration page and create your own password. Never share your password.
```


The template must be approved before the notification can be sent.
Business-initiated messages use an approved template.

## Supabase Edge Function secrets

Configure these secrets for the `hse-identity` Edge Function only:

- `WHATSAPP_ACCESS_TOKEN` — server-side system-user access token.
- `WHATSAPP_PHONE_NUMBER_ID` — the sending number's Phone Number ID (not the visible phone number).
- `WHATSAPP_ADMIN_TO` — `966559860900` (administrator's receiving number, digits only).
- `WHATSAPP_ADMIN_TEMPLATE_NAME` — `hse_activation_notice`.
- `WHATSAPP_EMPLOYEE_TEMPLATE_NAME` — `hse_activation_employee`.
- `WHATSAPP_TEMPLATE_LANGUAGE` — `en_US`.
- `WHATSAPP_API_VERSION` — `v27.0` (can be updated to a supported Graph API version).

Never put access tokens in browser files, GitHub, screenshots, or chat messages.

## Activation flow

1. Administrator first saves the employee's approved Saudi mobile number in Employee Access Management.
2. Employee enters full name, Employee ID and that same mobile number, explicitly agrees to WhatsApp account messages, completes Turnstile, then requests a code.
3. The server checks the employee ID, availability, pre-approved contact number, rate limit and CAPTCHA.
4. The server creates a one-use code (24-hour expiry), stores only its SHA-256 hash, sends the code to the employee using the approved employee template, and sends a separate full-detail notification to the administrator.
5. If WhatsApp does not accept the employee message, the administrator still has the code and can forward it manually.
6. The employee completes registration with the one-time code and a password.

If WhatsApp secrets/template are not configured, no activation code is issued. This avoids creating an unreachable code.
