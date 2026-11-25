import { runAuth } from "./service";

if (!runAuth("abcd")) {
  throw new Error("auth failed");
}
