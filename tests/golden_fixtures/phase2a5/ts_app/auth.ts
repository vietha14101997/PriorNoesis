import { Verifier } from "./types";

export class TokenChecker implements Verifier {
  verify(token: string): boolean {
    return token.length > 4;
  }
}
