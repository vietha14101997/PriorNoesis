package com.acme.core;

public record PointRecord(int x, String... tags) {
    public PointRecord {
        if (x < 0) {
            throw new IllegalArgumentException();
        }
    }

    public PointRecord(int x) {
        this(x, new String[0]);
    }

    public int x() {
        return x;
    }
}
