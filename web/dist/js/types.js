// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Shared wire-contract TypeScript types for Antigravity Guard v1.2.0.
export const APP_VERSION = "1.2.0";
export const TIME_RANGES = [
    "1m",
    "5m",
    "15m",
    "1h",
    "6h",
    "24h",
    "7d",
    "30d",
    "1y",
    "all",
];
export const SAMPLE_INTERVAL_OPTIONS = [1, 2, 5, 10, 30];
export const DEFAULT_TBW_PRESETS = [
    { label: "256 GB TLC (nominal reference)", capacity_gb: 256, rated_tbw: 150 },
    { label: "512 GB TLC (nominal reference)", capacity_gb: 512, rated_tbw: 300 },
    { label: "1 TB TLC (nominal reference)", capacity_gb: 1000, rated_tbw: 600 },
    { label: "2 TB TLC (nominal reference)", capacity_gb: 2000, rated_tbw: 1200 },
    { label: "4 TB TLC (nominal reference)", capacity_gb: 4000, rated_tbw: 2400 },
    { label: "8 TB TLC (nominal reference)", capacity_gb: 8000, rated_tbw: 4800 },
];
