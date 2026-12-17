const primary = true;
function isolated() {
  const primary = false;
  new https.Agent({ rejectUnauthorized: primary });
  const check = () => new https.Agent({ rejectUnauthorized: primary });
}
new https.Agent({ rejectUnauthorized: primary });

const one = { rejectUnauthorized: false, sslValidate: true };
const two = { sslValidate: true, rejectUnauthorized: true };
const child = { webPreferences: { webSecurity: false }, other: { sslValidate: true } };
const sibling = { webPreferences: { webSecurity: true }, other: { sslValidate: true } };
