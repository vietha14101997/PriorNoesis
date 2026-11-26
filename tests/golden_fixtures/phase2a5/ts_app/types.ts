export interface Verifier {
  verify(token: string): boolean;
}
