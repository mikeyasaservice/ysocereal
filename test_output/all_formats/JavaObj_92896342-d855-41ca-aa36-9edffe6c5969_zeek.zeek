# Java Serialization Detection - Detects Java serialized objects
# ID: JavaObj_92896342-d855-41ca-aa36-9edffe6c5969
# Severity: High

module Deserialization;

export {
    redef enum Notice::Type += {
        Serialization_Attack
    };
}

event http_entity_data(c: connection, is_orig: bool, length: count, data: string) {
    if ( "java.lang.Runtime" in data )
        NOTICE([
            $note=Serialization_Attack,
            $conn=c,
            $msg=fmt("Possible deserialization attack detected: Java Serialization Detection"),
            $identifier="JavaObj_92896342-d855-41ca-aa36-9edffe6c5969"
        ]);
    if ( "ProcessBuilder" in data )
        NOTICE([
            $note=Serialization_Attack,
            $conn=c,
            $msg=fmt("Possible deserialization attack detected: Java Serialization Detection"),
            $identifier="JavaObj_92896342-d855-41ca-aa36-9edffe6c5969"
        ]);
    if ( "test" in data )
        NOTICE([
            $note=Serialization_Attack,
            $conn=c,
            $msg=fmt("Possible deserialization attack detected: Java Serialization Detection"),
            $identifier="JavaObj_92896342-d855-41ca-aa36-9edffe6c5969"
        ]);
}
