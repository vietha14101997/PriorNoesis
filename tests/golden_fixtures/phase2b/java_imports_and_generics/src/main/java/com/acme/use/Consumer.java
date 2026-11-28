package com.acme.use;

import com.acme.imp.*;
import ext.unknown.*;
import static com.acme.imp.UtilA.*;
import static com.acme.imp.UtilB.*;

public class Consumer<T extends Number> extends BaseType implements AutoCloseable {
    private String ambiguousName;
    private UnknownType blockedWildcard;

    public int callHelper() {
        return helper(1);
    }

    @Override
    public void close() {
    }
}
