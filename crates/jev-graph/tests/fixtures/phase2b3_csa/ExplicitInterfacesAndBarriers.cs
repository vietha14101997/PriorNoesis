using System;

namespace Acme.Explicit;

public interface IA {
    void Bar();
    int Count { get; }
    event Action Changed;
}

public interface IB {
    void Bar();
}

public interface IRead<T> {
    T Get(T key);
}

public class Impl : IA, IB, IRead<int> {
    public void Bar() { }
    void IA.Bar() { }
    void IB.Bar() { }

    public int Count => 1;
    int IA.Count => 2;

    public event Action? Changed;
    event Action IA.Changed {
        add { }
        remove { }
    }

    int IRead<int>.Get(int key) => key;

    public int WithBarriers(int x) {
        int LocalFn(int v) => v + 1;
        Func<int, int> lam = a => a + x;
        Func<int, int> anon = delegate(int b) { return b + 1; };
        return LocalFn(lam(anon(x)));
    }

#if NET8_0
    public void ConditionalOnly() { }
#else
    public void ConditionalElse() { }
#endif

    public void UnconditionalSibling() { }
}
