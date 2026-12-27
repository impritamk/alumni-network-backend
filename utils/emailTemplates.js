const DEFAULT_APP_URL = "https://alumni-network-frontend-sepia.vercel.app";

function escapeHtml(str = "") {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getSafeUrl(rawUrl) {
  const candidate = String(rawUrl || process.env.FRONTEND_URL || DEFAULT_APP_URL).trim();
  if (/^https?:\/\//i.test(candidate)) return candidate;
  return DEFAULT_APP_URL;
}

function formatParagraphsHtml(text = "") {
  const blocks = String(text || "")
    .replace(/\r\n/g, "\n")
    .trim()
    .split(/\n\s*\n/)
    .filter(Boolean);

  if (blocks.length === 0) return "";

  return blocks
    .map(
      (paragraph) =>
        `<p style="margin: 0 0 16px 0; color: #3F3F46; font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 15px; line-height: 1.65;">${escapeHtml(paragraph).replace(/\n/g, "<br/>")}</p>`
    )
    .join("");
}

function wrapEmailLayout({ preheader = "", bodyHtml = "", footerText = "" }) {
  const safePreheader = escapeHtml(preheader);
  const safeFooter = escapeHtml(
    footerText ||
      "ConnectAlumni — Dedicated Alumni Network for Chaibasa Engineering College."
  );

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="X-UA-Compatible" content="IE=edge" />
  <title>ConnectAlumni</title>
</head>
<body style="margin: 0; padding: 0; background-color: #F4F5F2; font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%;">
  <div style="display: none; max-height: 0; overflow: hidden; opacity: 0; color: transparent; mso-hide: all;">
    ${safePreheader}
  </div>
  <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background-color: #F4F5F2;">
    <tr>
      <td align="center" style="padding: 28px 14px;">
        <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="max-width: 560px; background-color: #FFFFFF; border-radius: 14px; overflow: hidden; border: 1px solid #E4E4E7;">
          <!-- Brand Header -->
          <tr>
            <td align="left" bgcolor="#064E3B" style="background-color: #064E3B; background: linear-gradient(135deg, #064E3B 0%, #059669 100%); padding: 24px 28px;">
              <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">
                <tr>
                  <td>
                    <div style="font-family: 'Plus Jakarta Sans', 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 22px; font-weight: 800; letter-spacing: -0.02em; color: #FFFFFF; margin: 0;">
                      Connect<span style="color: #A7F3D0;">Alumni</span>
                    </div>
                    <div style="font-family: 'Inter', Helvetica, Arial, sans-serif; font-size: 12px; font-weight: 500; color: #D1FAE5; margin-top: 4px;">
                      Chaibasa Engineering College • Alumni Network
                    </div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- Main Body -->
          <tr>
            <td style="padding: 30px 28px 24px 28px; background-color: #FFFFFF;">
              ${bodyHtml}
            </td>
          </tr>
          <!-- Footer -->
          <tr>
            <td style="padding: 18px 28px 24px 28px; background-color: #FAFAF9; border-top: 1px solid #E4E4E7;">
              <p style="margin: 0; color: #71717A; font-family: 'Inter', Helvetica, Arial, sans-serif; font-size: 12px; line-height: 1.55;">
                ${safeFooter}
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

function buildCtaButtonHtml(url, label) {
  const safeUrl = escapeHtml(getSafeUrl(url));
  const safeLabel = escapeHtml(label || "Open ConnectAlumni");
  return `
    <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin: 22px 0 18px 0;">
      <tr>
        <td align="center" bgcolor="#059669" style="background-color: #059669; border-radius: 8px;">
          <a href="${safeUrl}" target="_blank" rel="noopener noreferrer" style="display: inline-block; padding: 13px 26px; font-family: 'Inter', Helvetica, Arial, sans-serif; font-size: 15px; font-weight: 700; color: #FFFFFF; text-decoration: none; border-radius: 8px;">
            ${safeLabel}
          </a>
        </td>
      </tr>
    </table>`;
}

function buildOtpEmail({ otp, expiryMinutes = 10 }) {
  const safeOtp = escapeHtml(otp);
  const bodyHtml = `
    <h1 style="margin: 0 0 12px 0; font-family: 'Plus Jakarta Sans', 'Inter', Helvetica, Arial, sans-serif; font-size: 21px; font-weight: 700; color: #18181B;">
      Verify your email address
    </h1>
    <p style="margin: 0 0 22px 0; color: #3F3F46; font-size: 15px; line-height: 1.65;">
      Welcome to the Chaibasa Engineering College Alumni Network! Use the verification code below to complete your registration.
    </p>
    <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="margin: 0 0 22px 0;">
      <tr>
        <td align="center" bgcolor="#ECFDF5" style="background-color: #ECFDF5; border: 1px solid #A7F3D0; border-radius: 10px; padding: 20px 16px;">
          <span style="font-family: 'Courier New', Courier, monospace; font-size: 34px; font-weight: 800; letter-spacing: 8px; color: #064E3B; display: inline-block;">
            ${safeOtp}
          </span>
        </td>
      </tr>
    </table>
    <p style="margin: 0; color: #52525B; font-size: 14px; line-height: 1.6;">
      This code will expire in <strong style="color: #18181B;">${escapeHtml(expiryMinutes)} minutes</strong>.
    </p>
  `;

  const htmlContent = wrapEmailLayout({
    preheader: `Your ConnectAlumni verification code is ${otp}`,
    bodyHtml,
    footerText:
      "If you did not request this verification code, you can safely ignore this email. No account will be created.",
  });

  const textContent = [
    "ConnectAlumni — Chaibasa Engineering College",
    "",
    "Verify your email address",
    "",
    `Your verification code is: ${otp}`,
    `This code will expire in ${expiryMinutes} minutes.`,
    "",
    "If you did not request this email, you can safely ignore it.",
  ].join("\n");

  return { htmlContent, textContent };
}

function buildPasswordResetEmail({ resetLink, expiryLabel = "1 hour" }) {
  const safeResetUrl = getSafeUrl(resetLink);
  const bodyHtml = `
    <h1 style="margin: 0 0 12px 0; font-family: 'Plus Jakarta Sans', 'Inter', Helvetica, Arial, sans-serif; font-size: 21px; font-weight: 700; color: #18181B;">
      Reset your password
    </h1>
    <p style="margin: 0 0 8px 0; color: #3F3F46; font-size: 15px; line-height: 1.65;">
      We received a request to reset the password for your ConnectAlumni account. Click the button below to choose a new password.
    </p>
    ${buildCtaButtonHtml(safeResetUrl, "Reset My Password")}
    <p style="margin: 0 0 16px 0; color: #52525B; font-size: 14px; line-height: 1.6;">
      This link will expire in <strong style="color: #18181B;">${escapeHtml(expiryLabel)}</strong>.
    </p>
    <p style="margin: 0; color: #71717A; font-size: 12px; line-height: 1.55; word-break: break-all;">
      If the button does not work, copy and paste this link into your browser:<br />
      <a href="${escapeHtml(safeResetUrl)}" style="color: #059669; text-decoration: underline;">${escapeHtml(safeResetUrl)}</a>
    </p>
  `;

  const htmlContent = wrapEmailLayout({
    preheader: "Reset your ConnectAlumni password",
    bodyHtml,
    footerText:
      "If you did not request a password reset, you can safely ignore this email—your password will remain unchanged.",
  });

  const textContent = [
    "ConnectAlumni — Chaibasa Engineering College",
    "",
    "Reset your password",
    "",
    "We received a request to reset the password for your ConnectAlumni account.",
    `Reset your password using this link (expires in ${expiryLabel}):`,
    safeResetUrl,
    "",
    "If you did not request a password reset, please ignore this email.",
  ].join("\n");

  return { htmlContent, textContent };
}

function buildNotificationEmail({
  name,
  content,
  ctaUrl,
  ctaText = "Open ConnectAlumni",
  footerNote,
}) {
  const displayName = String(name || "Alumni").trim() || "Alumni";
  const safeUrl = getSafeUrl(ctaUrl);
  const bodyHtml = `
    <h2 style="margin: 0 0 14px 0; font-family: 'Plus Jakarta Sans', 'Inter', Helvetica, Arial, sans-serif; font-size: 20px; font-weight: 700; color: #18181B;">
      Hi ${escapeHtml(displayName)},
    </h2>
    ${formatParagraphsHtml(content)}
    ${buildCtaButtonHtml(safeUrl, ctaText)}
    <p style="margin: 0; color: #71717A; font-size: 12px; line-height: 1.55; word-break: break-all;">
      Direct link: <a href="${escapeHtml(safeUrl)}" style="color: #059669; text-decoration: underline;">${escapeHtml(safeUrl)}</a>
    </p>
  `;

  const cleanPlainBody = String(content || "").replace(/\r\n/g, "\n").trim();
  const resolvedFooter =
    footerNote ||
    "You received this email from ConnectAlumni (Chaibasa Engineering College Alumni Network).";

  const htmlContent = wrapEmailLayout({
    preheader: cleanPlainBody.slice(0, 110),
    bodyHtml,
    footerText: resolvedFooter,
  });

  const textContent = [
    `Hi ${displayName},`,
    "",
    cleanPlainBody,
    "",
    `${ctaText}: ${safeUrl}`,
    "",
    "---",
    resolvedFooter,
  ].join("\n");

  return { htmlContent, textContent };
}

module.exports = {
  escapeHtml,
  buildOtpEmail,
  buildPasswordResetEmail,
  buildNotificationEmail,
};
