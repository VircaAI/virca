// SPDX-License-Identifier: AGPL-3.0-only

export const FINGERPRINT_FILE: string;
export const MANIFEST_FILE: string;
export function inputsFingerprint(webDir: string): string;
export function readDistFingerprint(webDir: string): string | null;
export function writeDistFingerprint(webDir: string): string;
export function checkDist(webDir: string): { ok: boolean; message: string };
export function checkBinary(webDir: string, binPath: string, version: string): { ok: boolean; message: string };
