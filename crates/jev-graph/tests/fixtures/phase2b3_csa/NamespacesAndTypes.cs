namespace Acme.Core;

public interface IRepo {
    int Count { get; }
}

public class Box { }
public class Box<T> {
    public T Value;
    public class Inner<U> {
        public U Get(T key) => default!;
    }
}
public class Box<T, U> { }

public struct Vec2 {
    public int X;
    public int Y;
}

public enum Status {
    None = 0,
    Ready = 1
}

public record Point(int X, int Y);
public record struct Metric(string Name, double Value);

public delegate void Notify(string msg);

file class FileHelper {
    internal static int Helper() => 1;
}

public partial class SplitWidget {
    public int PartA() => 1;
}

public class Service(IRepo repo) {
    public int Run() => repo.Count;
}
