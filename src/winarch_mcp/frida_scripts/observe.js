// Observations only: no replacements, memory writes, or return-value changes.
'use strict';
const options = __WINARCH_OPTIONS__;
let sent = 0, dropped = 0;
const installed = new Set();
const telemetry = {iat_calls: 0, last_iat_ms: null, core_loaded_ms: null, protection_candidates: 0};
function emit(event) {
    if (sent >= options.max_events) { dropped++; return; }
    sent++;
    event.timestamp_ms = Date.now();
    event.thread_id = Process.getCurrentThreadId();
    event.pid = Process.id;
    send(event);
}
function wide(value) { return value.isNull() ? null : value.readUtf16String(512); }
function guid(value) {
    if (value.isNull()) return null;
    return Array.from(new Uint8Array(value.readByteArray(16)))
        .map(x => x.toString(16).padStart(2, '0')).join('');
}
function frames(context) {
    try {
        return Thread.backtrace(context, Backtracer.ACCURATE).slice(0, 64).map(address => {
            const module = Process.findModuleByAddress(address);
            return {address: address.toString(), module: module ? module.name : null,
                    rva: module ? address.sub(module.base).toString() : null};
        });
    } catch (_) { return []; }
}
function entry(symbol, args, context) {
    const detail = {};
    if (symbol === 'LoadLibraryW' || symbol === 'LoadLibraryExW') {
        detail.path = wide(args[0]);
        if (symbol === 'LoadLibraryExW') detail.flags = args[2].toUInt32();
    } else if (symbol === 'LdrLoadDll') {
        const descriptor = args[2];
        const length = descriptor.readU16();
        const buffer = descriptor.add(Process.pointerSize === 8 ? 8 : 4).readPointer();
        detail.path = buffer.isNull() ? null : buffer.readUtf16String(Math.min(length / 2, 512));
    } else if (symbol === 'GetProcAddress') {
        detail.module_handle = args[0].toString();
        detail.requested_symbol = args[1].compare(ptr(65536)) < 0
            ? {ordinal: args[1].toUInt32()} : args[1].readCString(256);
    } else if (symbol === 'ShellExecuteW') {
        detail.window = args[0].toString();
        detail.operation = wide(args[1]);
        detail.file = wide(args[2]);
        detail.parameters = '<omitted>';
        detail.directory = wide(args[4]);
        detail.show_command = args[5].toInt32();
    } else if (symbol === 'WinVerifyTrust') {
        detail.window = args[0].toString();
        detail.action_guid_bytes = guid(args[1]);
        const trust = args[2];
        detail.ui_choice = trust.add(Process.pointerSize === 8 ? 24 : 12).readU32();
        detail.revocation_checks = trust.add(Process.pointerSize === 8 ? 28 : 16).readU32();
        detail.state_action = trust.add(Process.pointerSize === 8 ? 48 : 28).readU32();
        detail.provider_flags = trust.add(Process.pointerSize === 8 ? 72 : 40).readU32();
        const choice = trust.add(Process.pointerSize === 8 ? 32 : 20).readU32();
        detail.union_choice = choice;
        if (choice === 1) {
            const file = trust.add(Process.pointerSize === 8 ? 40 : 24).readPointer();
            detail.path = wide(file.add(Process.pointerSize === 8 ? 8 : 4).readPointer());
        }
    } else if (symbol === 'WinHttpConnect') {
        detail.server = wide(args[1]);
        detail.port = args[2].toUInt32();
    } else if (symbol === 'BitBlt') {
        detail.destination_dc = args[0].toString();
        detail.x = args[1].toInt32(); detail.y = args[2].toInt32();
        detail.width = args[3].toInt32(); detail.height = args[4].toInt32();
        detail.source_dc = args[5].toString();
        detail.source_x = args[6].toInt32(); detail.source_y = args[7].toInt32();
        detail.raster_operation = args[8].toUInt32();
    } else if (symbol === 'CreateDXGIFactory1') {
        detail.iid_bytes = guid(args[0]); detail.output_pointer = args[1].toString();
    } else if (symbol === 'AccessibleObjectFromWindow') {
        detail.window = args[0].toString(); detail.object_id = args[1].toUInt32();
        detail.iid_bytes = guid(args[2]); detail.output_pointer = args[3].toString();
    } else if (symbol === 'WinHttpAddRequestHeaders') {
        detail.request = args[0].toString();
        detail.headers = '<omitted: may contain credentials>';
        detail.header_length = args[2].toUInt32(); detail.modifiers = args[3].toUInt32();
    } else if (symbol === 'VirtualProtect') {
        detail.address = args[0].toString(); detail.size = args[1].toString();
        detail.new_protection = args[2].toUInt32();
    } else if (symbol === 'PdhAddEnglishCounterW') {
        detail.query = args[0].toString(); detail.counter_path = wide(args[1]);
        detail.user_data = args[2].toString(); detail.output_pointer = args[3].toString();
    } else if (symbol === 'SetWindowsHookExW') {
        detail.hook_id = args[0].toInt32(); detail.callback = args[1].toString();
        detail.module_handle = args[2].toString(); detail.target_thread = args[3].toUInt32();
    } else if (symbol === 'SendMessageW' || symbol === 'PostMessageW') {
        detail.window = args[0].toString(); detail.message = args[1].toUInt32();
        detail.wparam = args[2].toString(); detail.lparam = args[3].toString();
    } else if (symbol === 'CreateToolhelp32Snapshot') {
        detail.flags = args[0].toUInt32(); detail.target_pid = args[1].toUInt32();
    } else if (symbol === 'SetThreadContext') {
        detail.thread = args[0].toString(); detail.context = args[1].toString();
        detail.context_flags = args[1].add(Process.pointerSize === 8 ? 0x30 : 0).readU32();
    } else if (symbol === 'GetAdaptersInfo') {
        detail.buffer = args[0].toString(); detail.length_pointer = args[1].toString();
    } else if (symbol === 'CreateProcessW') {
        detail.application = wide(args[0]); detail.command_line = '<omitted>';
        detail.creation_flags = args[5].toUInt32(); detail.process_info_pointer = args[9].toString();
    } else {
        detail.argument_pointers = [args[0].toString(), args[1].toString()];
    }
    if (['loader_trust', 'dll_loader', 'api_boundary'].includes(options.preset))
        detail.backtrace = frames(context);
    return detail;
}
function addHooks(module) {
    for (const pair of options.hooks) {
        if (pair[0].toLowerCase() !== module.name.toLowerCase()) continue;
        const symbol = pair[1];
        const address = module.findExportByName(symbol);
        if (!address || installed.has(address.toString())) continue;
        installed.add(address.toString());
        try {
            Interceptor.attach(address, {
                onEnter(args) {
                    this.callId = `${Process.getCurrentThreadId()}:${Date.now()}:${sent}`;
                    const event = {kind: 'api_enter', module: module.name, symbol, call_id: this.callId};
                    const caller = Process.findModuleByAddress(this.returnAddress);
                    event.caller = {address: this.returnAddress.toString(), module: caller ? caller.name : null,
                                    rva: caller ? this.returnAddress.sub(caller.base).toString() : null};
                    if (symbol === 'GetProcAddress' && caller && caller.name.toLowerCase() === '360auto.dll') {
                        telemetry.iat_calls++; telemetry.last_iat_ms = Date.now();
                    }
                    if (symbol === 'VirtualProtect') {
                        const owner = Process.findModuleByAddress(args[0]);
                        this.coreProtect = owner && owner.name.toLowerCase() === '360auto.dll';
                        this.oldProtectionPointer = args[3]; this.newProtection = args[2].toUInt32();
                        this.protectionAddress = args[0].toString();
                        this.protectionStack = this.coreProtect ? frames(this.context) : [];
                    }
                    this.processInfo = symbol === 'CreateProcessW' ? args[9] : null;
                    this.outputPointer = symbol === 'CreateDXGIFactory1' ? args[1] :
                        symbol === 'AccessibleObjectFromWindow' ? args[3] : null;
                    try { Object.assign(event, entry(symbol, args, this.context)); }
                    catch (error) { event.read_error = String(error); }
                    emit(event);
                },
                onLeave(retval) {
                    const event = {kind: 'api_leave', module: module.name, symbol,
                                   call_id: this.callId, return_value: retval.toString()};
                    if (symbol === 'VirtualProtect' && this.coreProtect && retval.toInt32() !== 0) {
                        try {
                            const old = this.oldProtectionPointer.readU32();
                            if ((old & 0xff) !== (this.newProtection & 0xff) &&
                                [0x20, 0x40, 0x80].includes(this.newProtection & 0xff)) {
                                telemetry.protection_candidates++;
                                emit({kind: 'core_protection_transition', address: this.protectionAddress,
                                      old_protection: old, new_protection: this.newProtection,
                                      backtrace: this.protectionStack, unpack_complete: 'unknown'});
                            }
                        } catch (error) { event.read_error = String(error); }
                    }
                    if (this.processInfo && retval.toInt32() !== 0) {
                        try { event.child_pid = this.processInfo.add(Process.pointerSize * 2).readU32(); }
                        catch (error) { event.read_error = String(error); }
                    }
                    if (this.outputPointer && retval.toInt32() >= 0) {
                        try { event.output_value = this.outputPointer.readPointer().toString(); }
                        catch (error) { event.read_error = String(error); }
                    }
                    emit(event);
                }
            });
            emit({kind: 'hook_installed', module: module.name, symbol, address: address.toString()});
        } catch (error) {
            emit({kind: 'hook_error', module: module.name, symbol, error: String(error)});
        }
    }
}
// Receives existing modules immediately, then future load notifications.
const observer = Process.attachModuleObserver({
    onAdded(module) {
        if (module.name.toLowerCase() === '360auto.dll') telemetry.core_loaded_ms = Date.now();
        emit({kind: 'module_added', name: module.name, path: module.path,
              base: module.base.toString(), size: module.size});
        addHooks(module);
        if (options.preset === 'api_boundary' && module.name.toLowerCase() === '360autoext.dll') {
            try {
                Interceptor.attach(module.base.add(0xcdf0), {
                    onEnter(args) {
                        const event = {kind: 'extension_callback_enter', module: module.name,
                                       callback_rva: '0xcdf0', backtrace: frames(this.context)};
                        try { Object.assign(event, entry('ShellExecuteW', args, this.context)); }
                        catch (error) { event.read_error = String(error); }
                        emit(event);
                    }
                });
                emit({kind: 'callback_hook_installed', module: module.name, rva: '0xcdf0',
                      assumption: 'RVA from the selected 360AutoExt artifact; verify module hash'});
            } catch (error) { emit({kind: 'hook_error', module: module.name, error: String(error)}); }
        }
    },
    onRemoved(module) {
        emit({kind: 'module_removed', name: module.name, base: module.base.toString()});
    }
});
rpc.exports = {
    summary() { return {sent, dropped, installed_hooks: installed.size, telemetry}; },
    telemetry() { return telemetry; }
};
emit({kind: 'trace_ready', preset: options.preset});
