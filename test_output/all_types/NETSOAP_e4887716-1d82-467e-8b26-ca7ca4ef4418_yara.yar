rule _NET_SOAP_Detection {
    meta:
        description = "Detects .NET SOAP serialization"
        severity = "High"
        id = "NETSOAP_e4887716-1d82-467e-8b26-ca7ca4ef4418"
    strings:
        $pattern_0 = { 3c534f4150 }
        $pattern_1 = { 3c534f41502d454e56 }
        $keyword_0 = "System.Runtime.Serialization"
        $keyword_1 = "test"
        $encoded_rot13_0 = { 3c46424e43 }
        $encoded_rot13_1 = { 3c46424e432d524149 }
        $encoded_raw_0 = { 3c534f4150 }
        $encoded_raw_1 = { 3c534f41502d454e56 }
        $encoded_url_0 = { 253343534f4150 }
        $encoded_url_1 = { 253343534f41502d454e56 }
        $encoded_utf16be_0 = { 003c0053004f00410050 }
        $encoded_utf16be_1 = { 003c0053004f00410050002d0045004e0056 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f374d4a396e634d41414362353453434251414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f374d4a396e634d3048583143774d415857344b63776b414141413d }
        $encoded_utf16le_0 = { 3c0053004f0041005000 }
        $encoded_utf16le_1 = { 3c0053004f00410050002d0045004e005600 }
        $encoded_base64_0 = { 50464e505156413d }
        $encoded_base64_1 = { 50464e505156417452553557 }
        $encoded_zlib_0 = { 789cb309f6770c0000043c0170 }
        $encoded_zlib_1 = { 789cb309f6770cd075f50b03000c710286 }
        $encoded_base64_offset_0 = { 38553039425541 }
        $encoded_base64_offset_1 = { 385530394255433146546c59 }
        $encoded_hex_0 = { 33633533346634313530 }
        $encoded_hex_1 = { 336335333466343135303264343534653536 }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
