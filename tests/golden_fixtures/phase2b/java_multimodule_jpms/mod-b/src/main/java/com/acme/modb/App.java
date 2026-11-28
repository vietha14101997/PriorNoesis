package com.acme.modb;

import com.acme.moda.api.PublicApi;
import com.acme.moda.internal.HiddenImpl;

public class App {
    public void run() {
        new PublicApi().ping();
        new HiddenImpl().secret();
    }
}
