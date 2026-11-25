export interface TokenValidator {
  verify(token: string): boolean;
}

export class DefaultValidator implements TokenValidator {
  verify(token: string): boolean {
    return token.length > 3;
  }
}
