import { TokenChecker } from "./auth";

export function checkSession(token: string): boolean {
  const checker = new TokenChecker();
  return checker.verify(token);
}
