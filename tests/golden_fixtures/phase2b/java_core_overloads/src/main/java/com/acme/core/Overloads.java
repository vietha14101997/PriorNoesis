package com.acme.core;

/**
 * Core Java overload, varargs, nested declaration, and J-B control fixture.
 */
public class Overloads {
    private int count;
    private String alpha = "a", beta[] = {};

    public Overloads() {
        this.count = 0;
    }

    public Overloads(int count) {
        this.count = count;
    }

    public int compute(int x) {
        return x + count;
    }

    public int compute(String s) {
        return s.length();
    }

    public int compute(int x, final @Marker("tag") String s) {
        return x + s.length();
    }

    public int compute(String... tags) {
        return tags.length;
    }

    public int compute(int[][] matrix) {
        return matrix.length;
    }

    public int format(int values[]) {
        return values.length;
    }

    public int touch(Overloads this, int x) {
        return x + 1;
    }

    public void multiFieldDemo() {
        int local = alpha.length() + beta.length;
        if (local > 0) {
            secret();
        }
    }

    private void secret() {
    }

    public static class StaticNested {
        public void ping() {
        }
    }

    public class Inner {
        public void shadow(int n) {
        }

        public void invokeControls() {
            secret();
        }
    }

    public enum Status {
        OK {
            int code() {
                return 0;
            }
        },
        FAIL;

        public int rank() {
            return 1;
        }
    }

    public interface Greeter {
        String greet(String name);
    }

    public @interface Marker {
        String value() default "";
    }

    // D2: No synthetic implicit constructor node; `new PlainNoCtor()` must not emit Calls to type.
    public static class PlainNoCtor {
        public void ping() {
        }
    }

    // J-C01: Variable-arity declarations participate in fixed-invocation phase via equivalent array type.
    public static class VarargsFixedControl {
        public void accept(int x) {
        }

        public void accept(String... xs) {
        }

        public void pick(String[] xs) {
        }

        public void pick(Object... xs) {
        }

        public void exercise() {
            accept(new String[]{"a"});
            pick(new String[]{"a"});
        }
    }

    // J-C02: Array dimension mismatch alone does not prove inapplicability.
    public static class ArrayCovControl {
        public static class Base {
        }

        public static class Sub extends Base {
        }

        public void sink(Object o) {
        }

        public void sink(String... s) {
        }

        public void cov(Base[] xs) {
        }

        public void cov(int n) {
        }

        public void exercise() {
            sink(new String[]{"a"});
            cov(new Sub[0]);
        }
    }

    // J-C03: Incomplete candidate discovery must fail closed (no direct-decl exact-match bypass).
    public static class SubExt extends ExternalUnknownBase {
        public void target(String s) {
        }

        public void exercise() {
            target("hi");
        }
    }

    // J-C04: Lexical method-name shadowing & enclosing top-level private boundary.
    public static class OuterShadow {
        public void shadow(String s) {
        }

        private void secret() {
        }

        public class InnerShadow {
            public void shadow(int n) {
            }

            public void exercise() {
                shadow("hi");
                secret();
            }
        }
    }

    // Method references are not Calls; anonymous/local/lambda bodies are scope barriers.
    public static class BarrierControl {
        public void noop() {
        }

        public void exercise() {
            Runnable r1 = this::noop;
            Runnable r2 = new Runnable() {
                public void run() {
                    noop();
                }
            };
            class LocalHelper {
                void go() {
                    noop();
                }
            }
            Runnable r3 = () -> noop();
            r1.run();
            r2.run();
            r3.run();
            new LocalHelper().go();
        }
    }
}
