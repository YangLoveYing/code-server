import { logger } from "@coder/logger"
import * as crypto from "crypto"
import * as express from "express"
import { promises as fs } from "fs"
import * as http from "http"
import * as net from "net"
import * as os from "os"
import * as path from "path"
import { logError } from "../../common/util"
import { AuthType, CodeArgs, toCodeArgs } from "../cli"
import { isDevMode, vsRootPath } from "../constants"
import { authenticated, ensureAuthenticated, ensureOrigin, redirect, replaceTemplates, self } from "../http"
import { SocketProxyProvider } from "../socket"
import { isFile } from "../util"
import { type WebsocketRequest, Router as WsRouter } from "../wsRouter"
import { authorizeFolderRequest } from "../xauth"

export const router = express.Router()

export const wsRouter = WsRouter()

/**
 * The API of VS Code's web client server.  code-server delegates requests to VS
 * Code here.
 *
 * @see ../../../lib/vscode/src/vs/server/node/server.main.ts:72
 */
export interface IVSCodeServerAPI {
  handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void>
  handleUpgrade(req: http.IncomingMessage, socket: net.Socket): void
  handleServerError(err: Error): void
  dispose(): void
}

/**
 * VS Code's CLI entrypoint (../../../lib/vscode/src/server-main.js).
 *
 * Normally VS Code will run `node server-main.js` which starts either the web
 * server or the CLI (for installing extensions, etc) but we patch it so we can
 * `require` it and call its functions directly in order to integrate with our
 * web server.
 */
export type VSCodeModule = {
  // See ../../../lib/vscode/src/server-main.js:339.
  loadCodeWithNls(): Promise<{
    // See ../../../lib/vscode/src/vs/server/node/server.main.ts:72.
    createServer(address: string | net.AddressInfo | null, args: CodeArgs): Promise<IVSCodeServerAPI>
    // See ../../../lib/vscode/src/vs/server/node/server.main.ts:65.
    spawnCli(args: CodeArgs): Promise<void>
  }>
}

/**
 * Load then create the VS Code server.
 */
async function loadVSCode(req: express.Request): Promise<IVSCodeServerAPI> {
  // Since server-main.js is an ES module, we have to use `import`.  However,
  // tsc will transpile this to `require` unless we change our module type,
  // which will also require that we switch to ESM, since a hybrid approach
  // breaks importing `rotating-file-stream` for some reason.  To work around
  // this, use `eval` for now, but we should consider switching to ESM.
  let modPath = path.join(vsRootPath, "out/server-main.js")
  if (os.platform() === "win32") {
    // On Windows, absolute paths of ESM modules must be a valid file URI.
    modPath = "file:///" + modPath.replace(/\\/g, "/")
  }
  const mod = (await eval(`import("${modPath}")`)) as VSCodeModule
  const serverModule = await mod.loadCodeWithNls()
  return serverModule.createServer(null, {
    ...(await toCodeArgs(req.args)),
    "accept-server-license-terms": true,
    // This seems to be used to make the connection token flags optional (when
    // set to 1.63) but we have always included them.
    compatibility: "1.64",
    "without-connection-token": true,
  })
}

// To prevent loading the module more than once at a time.  We also have the
// resolved value so you do not need to `await` everywhere.
let vscodeServerPromise: Promise<IVSCodeServerAPI> | undefined

// The resolved value from the dynamically loaded VS Code server.  Do not use
// without first calling and awaiting `ensureCodeServerLoaded`.
let vscodeServer: IVSCodeServerAPI | undefined

/**
 * Ensure the VS Code server is loaded.
 */
export const ensureVSCodeLoaded = async (
  req: express.Request,
  _: express.Response,
  next: express.NextFunction,
): Promise<void> => {
  if (vscodeServer) {
    return next()
  }
  if (!vscodeServerPromise) {
    vscodeServerPromise = loadVSCode(req)
  }
  try {
    vscodeServer = await vscodeServerPromise
  } catch (error) {
    vscodeServerPromise = undefined // Unset so we can try again.
    logError(logger, "CodeServerRouteWrapper", error)
    if (isDevMode) {
      return next(
        new Error(
          (error instanceof Error ? error.message : error) +
            " (Have you applied the patches? If so, VS Code may still be compiling)",
        ),
      )
    }
    return next(error)
  }
  return next()
}

router.get("/", ensureVSCodeLoaded, async (req, res, next) => {
  const isAuthenticated = await authenticated(req)
  const NO_FOLDER_OR_WORKSPACE_QUERY = !req.query.folder && !req.query.workspace
  // Ew means the workspace was closed so clear the last folder/workspace.
  const FOLDER_OR_WORKSPACE_WAS_CLOSED = req.query.ew

  if (!isAuthenticated) {
    const to = self(req)
    return redirect(req, res, "login", {
      to: to !== "/" ? to : undefined,
    })
  }

  // In XToken mode the folder must be authorized against x-service.  The
  // last-opened and CLI-argument redirects are disabled since a workspace
  // parameter would bypass the folder check.
  if (req.args.auth === AuthType.XToken) {
    await authorizeFolderRequest(req)
    return next()
  }

  if (NO_FOLDER_OR_WORKSPACE_QUERY && !FOLDER_OR_WORKSPACE_WAS_CLOSED) {
    const settings = await req.settings.read()
    const lastOpened = settings.query || {}
    // This flag disables the last opened behavior
    const IGNORE_LAST_OPENED = req.args["ignore-last-opened"]
    const HAS_LAST_OPENED_FOLDER_OR_WORKSPACE = lastOpened.folder || lastOpened.workspace
    const HAS_FOLDER_OR_WORKSPACE_FROM_CLI = req.args._.length > 0
    const to = self(req)

    let folder = undefined
    let workspace = undefined

    // Redirect to the last folder/workspace if nothing else is opened.
    if (HAS_LAST_OPENED_FOLDER_OR_WORKSPACE && !IGNORE_LAST_OPENED) {
      folder = lastOpened.folder
      workspace = lastOpened.workspace
    } else if (HAS_FOLDER_OR_WORKSPACE_FROM_CLI) {
      const lastEntry = path.resolve(req.args._[req.args._.length - 1])
      const entryIsFile = await isFile(lastEntry)
      const IS_WORKSPACE_FILE = entryIsFile && path.extname(lastEntry) === ".code-workspace"

      if (IS_WORKSPACE_FILE) {
        workspace = lastEntry
      } else if (!entryIsFile) {
        folder = lastEntry
      }
    }

    if (folder || workspace) {
      return redirect(req, res, to, {
        folder,
        workspace,
      })
    }
  }

  // Store the query parameters so we can use them on the next load.  This
  // also allows users to create functionality around query parameters.
  await req.settings.write({ query: req.query })

  next()
})

router.get("/manifest.json", async (req, res) => {
  res.writeHead(200, { "Content-Type": "application/manifest+json" })

  res.end(
    replaceTemplates(
      req,
      JSON.stringify(
        {
          name: req.args["app-name"],
          short_name: req.args["app-name"],
          start_url: ".",
          display: "fullscreen",
          display_override: ["window-controls-overlay"],
          description: "Run Code on a remote server.",
          icons: [192, 512]
            .map((size) => [
              {
                src: `{{BASE}}/_static/src/browser/media/pwa-icon-${size}.png`,
                type: "image/png",
                sizes: `${size}x${size}`,
                purpose: "any",
              },
              {
                src: `{{BASE}}/_static/src/browser/media/pwa-icon-maskable-${size}.png`,
                type: "image/png",
                sizes: `${size}x${size}`,
                purpose: "maskable",
              },
            ])
            .flat(),
        },
        null,
        2,
      ),
    ),
  )
})

let mintKeyPromise: Promise<Buffer> | undefined
router.post("/mint-key", async (req, res) => {
  if (!mintKeyPromise) {
    mintKeyPromise = new Promise(async (resolve) => {
      const keyPath = path.join(req.args["user-data-dir"], "serve-web-key-half")
      logger.debug(`Reading server web key half from ${keyPath}`)
      try {
        resolve(await fs.readFile(keyPath))
        return
      } catch (error: any) {
        if (error.code !== "ENOENT") {
          logError(logger, `read ${keyPath}`, error)
        }
      }
      // VS Code wants 256 bits.
      const key = crypto.randomBytes(32)
      try {
        await fs.writeFile(keyPath, key)
      } catch (error: any) {
        logError(logger, `write ${keyPath}`, error)
      }
      resolve(key)
    })
  }
  const key = await mintKeyPromise
  res.end(key)
})

router.all(/.*/, ensureAuthenticated, ensureVSCodeLoaded, async (req, res) => {
  // Wrap res.end to intercept VS Code's workbench.html response and inject
  // additionalBuiltinExtensions (register office as a system extension so
  // its webview URI becomes http(s) and bypasses the whitelist IPC check).
  injectAdditionalBuiltinExtensions(res)
  vscodeServer!.handleRequest(req, res)
})

const socketProxyProvider = new SocketProxyProvider()
wsRouter.ws(/.*/, ensureOrigin, ensureAuthenticated, ensureVSCodeLoaded, async (req: WebsocketRequest) => {
  const wrappedSocket = await socketProxyProvider.createProxy(req.ws)
  // This should actually accept a duplex stream but it seems Code has not
  // been updated to match the Node 16 types so cast for now.  There does not
  // appear to be any code specific to sockets so this should be fine.
  vscodeServer!.handleUpgrade(req, wrappedSocket as net.Socket)

  req.ws.resume()
})

export function dispose() {
  vscodeServer?.dispose()
  socketProxyProvider.stop()
}

/**
 * Inject additionalBuiltinExtensions into VS Code's workbench.html response.
 *
 * VS Code serializes workbenchWebConfiguration with double-quotes replaced by
 * &quot; (see webClientServer.ts asJSON). We parse that HTML-escaped JSON,
 * merge our entries with dedup, and write it back before the response is sent.
 *
 * Only runs for responses with Content-Type containing "text/html" and
 * containing the vscode-workbench-web-configuration meta tag — all other
 * responses pass through untouched.
 */
function injectAdditionalBuiltinExtensions(res: http.ServerResponse): void {
  // Extension directory names (under <vsRoot>/extensions/) to register as
  // system builtin extensions at runtime. Adding an entry here makes VS Code
  // treat the extension as bundled: its webview URI becomes http(s) and
  // bypasses the IPC whitelist check for /vscode-resource paths.
  // Add new entries here as more third-party extensions need the same treatment.
  const ADDITIONAL_BUILTIN_EXTENSION_IDS = [
    "cweijan.vscode-office",
  ]

  const originalEnd = res.end.bind(res)
  const originalWrite = res.write.bind(res)

  let chunks: Buffer[] = []
  let contentTypeChecked = false
  let shouldIntercept = false

  const checkContentType = (): boolean => {
    if (contentTypeChecked) return shouldIntercept
    contentTypeChecked = true
    const ct = res.getHeader("content-type")
    shouldIntercept = typeof ct === "string" && ct.includes("text/html")
    return shouldIntercept
  }

  res.write = ((chunk: any, encoding?: any, cb?: any) => {
    if (checkContentType()) {
      if (typeof chunk === "string") chunk = Buffer.from(chunk, encoding)
      chunks.push(chunk)
      if (typeof encoding === "function") cb = encoding
      if (typeof cb === "function") cb()
      return true
    }
    return originalWrite(chunk, encoding, cb)
  }) as typeof res.write

  res.end = ((chunk?: any, encoding?: any, cb?: any) => {
    if (typeof chunk === "function") {
      cb = chunk
      chunk = undefined
    } else if (typeof encoding === "function") {
      cb = encoding
      encoding = undefined
    }

    if (chunk && checkContentType()) {
      if (typeof chunk === "string") chunk = Buffer.from(chunk, encoding)
      chunks.push(chunk)
    }

    if (!shouldIntercept || chunks.length === 0) {
      // Not HTML or VS Code wrote nothing — pass through.
      return originalEnd(chunk, encoding, cb)
    }

    const html = Buffer.concat(chunks).toString("utf-8")

    // Find the meta tag with the web configuration JSON.
    const metaPattern = /<meta id="vscode-workbench-web-configuration" data-settings="([^"]*)">/
    const match = html.match(metaPattern)
    if (!match) {
      // Tag not found — not a workbench page, pass through unchanged.
      return originalEnd(html, encoding, cb)
    }

    const escapedJson = match[1]
    const rawJson = escapedJson.replace(/&quot;/g, '"')

    let config: any
    try {
      config = JSON.parse(rawJson)
    } catch (err) {
      logger.error(`Failed to parse workbenchWebConfiguration JSON: ${err instanceof Error ? err.message : String(err)}`)
      return originalEnd(html, encoding, cb)
    }

    // Read remoteAuthority + serverBasePath from the existing JSON — these are
    // always present and give us enough to construct the extension URI.
    // remoteAuthority looks like "vscode-web-default:80" or "localhost:8080".
    const { remoteAuthority, serverBasePath } = config as {
      remoteAuthority?: string
      serverBasePath?: string
    }
    if (!remoteAuthority || !serverBasePath) {
      logger.debug("remoteAuthority or serverBasePath missing, skip injection")
      return originalEnd(html, encoding, cb)
    }

    // Parse scheme from remoteAuthority (e.g. "vscode-web-default" from
    // "vscode-web-default:80"). Default to "http" if colon not found.
    const authority = remoteAuthority
    const scheme = authority.includes(":") ? authority.split(":")[0] : "http"

    // Build URI for each configured extension.
    const newUris = ADDITIONAL_BUILTIN_EXTENSION_IDS.map((id) => ({
      scheme,
      authority,
      path: `${serverBasePath}/extensions/${id}`,
    }))

    // Merge with dedup — entries with identical scheme+authority+path count
    // as duplicates; MarketplaceExtension entries dedup by id.
    const existing: any[] = Array.isArray(config.additionalBuiltinExtensions)
      ? config.additionalBuiltinExtensions
      : []

    const isDup = (entry: any): boolean => {
      if (entry && typeof entry.scheme === "string" && typeof entry.path === "string") {
        return existing.some(
          (e) =>
            e &&
            e.scheme === entry.scheme &&
            e.authority === entry.authority &&
            e.path === entry.path,
        )
      }
      // MarketplaceExtension style — dedup by id.
      if (entry && typeof entry.id === "string") {
        return existing.some((e) => e && e.id === entry.id)
      }
      return false
    }

    const dedupedNew = newUris.filter((uri) => !isDup(uri))
    if (dedupedNew.length > 0) {
      config.additionalBuiltinExtensions = [...existing, ...dedupedNew]
    }

    // Serialize back — VS Code's asJSON replaces " with &quot;.
    const newEscapedJson = JSON.stringify(config).replace(/"/g, "&quot;")
    const newHtml = html.replace(metaPattern, `<meta id="vscode-workbench-web-configuration" data-settings="${newEscapedJson}">`)

    return originalEnd(newHtml, encoding, cb)
  }) as typeof res.end
}
