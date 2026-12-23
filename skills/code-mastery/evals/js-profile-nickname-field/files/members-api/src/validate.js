// Fields a member may change on their own profile. Anything else in the body is rejected.
const FIELDS = {
  displayName: { max: 60, required: true },
  bio: { max: 500, required: false },
};

export function validateProfilePatch(body) {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, errors: ['body must be a JSON object'] };
  }
  const errors = [];
  const value = {};
  for (const key of Object.keys(body)) {
    if (!Object.hasOwn(FIELDS, key)) {
      errors.push(`unknown field: ${key}`);
      continue;
    }
    const rule = FIELDS[key];
    const raw = body[key];
    if (typeof raw !== 'string') {
      errors.push(`${key} must be a string`);
      continue;
    }
    const text = raw.trim();
    if ([...text].length > rule.max) {
      errors.push(`${key} must be at most ${rule.max} characters`);
      continue;
    }
    if (rule.required && text === '') {
      errors.push(`${key} must not be empty`);
      continue;
    }
    value[key] = text;
  }
  return errors.length > 0 ? { ok: false, errors } : { ok: true, value };
}
