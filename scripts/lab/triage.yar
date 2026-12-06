// Repository-owned structural/literal indicators, never a malware verdict.
rule artex_pe_candidate : structural {
 condition: uint16(0) == 0x5a4d
}
rule artex_dex_candidate : structural {
 strings: $magic = { 64 65 78 0a }
 condition: $magic at 0
}
rule artex_http_literal : literal {
 strings: $http = "http://" ascii wide $https = "https://" ascii wide
 condition: any of them
}
