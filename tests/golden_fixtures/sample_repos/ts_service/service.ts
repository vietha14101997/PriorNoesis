import { DefaultValidator } from "./validator";

export function runAuth(token: string): boolean {
  const v = new DefaultValidator();
  return v.verify(token);
}
