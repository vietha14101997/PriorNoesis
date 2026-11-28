namespace Acme.Sigs;

public class OverloadHost {
    static OverloadHost() { }
    public OverloadHost() { }
    public OverloadHost(int x) { }

    public int Compute(int a) => a;
    public int Compute(int a, int b = 1) => a + b;
    public void Join(params string[] items) { }
    public void Grid(int /* [a] */ [,] matrix) { }
    public void Jagged(int /* [b] */ [][] jagged) { }
}

public class AliasHost {
    public void Prim(int x) { }
    public void Prim(System.Int32 x) { }
}

public class AliasDistinctHost {
    public void Prim(int x) { }
    public void Prim(Int32 x) { }
}

public class NullableHost {
    public void Val(int x) { }
    public void Val(int? x) { }
}

public class NullableRefCollision {
    public void Ref(string s) { }
    public void Ref(string? s) { }
}

public class DynamicCollision {
    public void Dyn(object o) { }
    public void Dyn(dynamic d) { }
}

public class RefModeValid {
    public void M(int x) { }
    public void M(ref int x) { }
}

public class RefModeCollision {
    public void M(ref int x) { }
    public void M(out int x) { x = 0; }
}

public class RefInCollision {
    public void M(in int x) { }
    public void M(ref readonly int x) { }
}

public class GenericBinder<T> {
    public void Map<U>(T first, U second) { }
}

public class GenericBinderCollision<T> {
    public void Dup<U>(T x) { }
    public void Dup<V>(T y) { }
}
