package com.acme.core;

import java.util.List;
import java.util.Set;

/**
 * Intentional negative/positive control fixture for erased-signature & varargs/array collisions.
 */
public class Collisions {
    public void dupVar(String... xs) {
    }

    public void dupVar(String[] xs) {
    }

    public void dupList(List<String> xs) {
    }

    public void dupList(List<Integer> xs) {
    }

    public <T> void dupTv(T x) {
    }

    public void dupTv(Object x) {
    }

    public <T extends Number & Comparable<T>> void dupBound(T x) {
    }

    public void dupBound(Number x) {
    }

    public void dupAlias(String x) {
    }

    public void dupAlias(java.lang.String x) {
    }

    public void okGeneric(List<String> xs) {
    }

    public void okGeneric(Set<String> xs) {
    }

    public static class GenericBox<T> {
        public void put(T x) {
        }

        public void put(Object x) {
        }

        public static class StaticNested {
            public void put(T x) {
            }

            public void put(Object x) {
            }
        }
    }
}
