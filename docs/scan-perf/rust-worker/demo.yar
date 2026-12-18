rule RuniuDemoMarker {
    strings:
        $marker = "RUNIU_DEMO_MARKER" ascii
    condition:
        $marker
}
