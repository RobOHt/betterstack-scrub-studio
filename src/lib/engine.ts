// Runs Better Stack's own VRL engine (github.com/BetterStackHQ/vrl), compiled to WebAssembly from ../../engine.

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json }
export interface Run {
  event: Json
  ms: number
}
export interface Program {
  run(event: Json): Run
}
export interface Engine {
  compile(source: string): Program
}

interface Exports {
  memory: WebAssembly.Memory
  alloc(size: number): number
  dealloc(pointer: number, size: number): void
  program(pointer: number, size: number): bigint
  run(program: number, pointer: number, size: number): bigint
}

export async function createEngine(wasm: BufferSource | WebAssembly.Module): Promise<Engine> {
  const module = wasm instanceof WebAssembly.Module ? wasm : await WebAssembly.compile(wasm)
  // The engine's time and random functions would need these. Scrubbing doesn't use them, so they only have to exist.
  const imports: WebAssembly.Imports = {}
  for (const { module: from, name } of WebAssembly.Module.imports(module)) {
    ;(imports[from] ??= {})[name] = () => {
      throw new Error(`${name} isn't available here`)
    }
  }
  const { exports } = await WebAssembly.instantiate(module, imports)
  const wasmExports = exports as unknown as Exports
  const { memory, alloc, dealloc, program, run } = wasmExports

  function call(send: (pointer: number, size: number) => bigint, text: string): { [key: string]: Json } {
    const input = new TextEncoder().encode(text)
    const pointer = alloc(input.length)
    new Uint8Array(memory.buffer, pointer, input.length).set(input)
    const packed = BigInt.asUintN(64, send(pointer, input.length))
    dealloc(pointer, input.length)
    const at = Number(packed >> 32n)
    const size = Number(packed & 0xffffffffn)
    const output = new TextDecoder().decode(new Uint8Array(memory.buffer, at, size))
    dealloc(at, size)
    return JSON.parse(output)
  }

  return {
    compile(source) {
      const compiled = call(program, source)
      if (typeof compiled.id !== 'number') throw new Error(String(compiled.error))
      const id = compiled.id
      return {
        run(event) {
          const text = JSON.stringify(event)
          const start = performance.now()
          const result = call((pointer, size) => run(id, pointer, size), text)
          const ms = performance.now() - start
          if ('error' in result) throw new Error(String(result.error))
          return { event: result.event, ms }
        },
      }
    },
  }
}
