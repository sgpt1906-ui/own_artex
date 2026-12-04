// Radix Select rejects empty-string item values, so the LLM profile form maps
// omitted ("") stored settings to UNSET rather than "none". That keeps an
// explicit reasoning_effort="none" distinct from an omitted setting, which is
// critical for gateways like Numes that default an omitted effort to "high".
export const UNSET = "__unset__";

export const fromStore = (value?: string): string => (value ? value : UNSET);

export const toStore = (value: string): string => (value === UNSET ? "" : value);

export const EXPLICIT_EFFORT_LEVELS = ["none", "low", "medium", "high", "xhigh", "max"] as const;
