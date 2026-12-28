<?php

declare(strict_types=1);

/**
 * Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
 */

namespace Erikwang2013\Security\Middleware\Hyperf;

use Erikwang2013\Security\SecurityGuard;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

class SecurityMiddleware implements MiddlewareInterface
{
    private static bool $initialized = false;

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (!self::$initialized) {
            self::$initialized = true;

            // Hyperf config path: config/autoload/security.php
            $publishPath = BASE_PATH . '/config/autoload/security.php';
            if (file_exists($publishPath)) {
                SecurityGuard::init(require $publishPath);
            } else {
                SecurityGuard::init(require dirname(__DIR__, 2) . '/config/security.php');
            }
        }

        $cookies = $request->getCookieParams() ?? [];

        $files = $this->extractFiles($request->getUploadedFiles());

        // Every source keeps its value in the scan even when the names collide.
        // Order is Hyperf's own precedence (query over body), unchanged.
        $data = SecurityGuard::mergeRequestSources([
            'cookie' => $cookies,
            'body'   => $request->getParsedBody() ?? [],
            'query'  => $request->getQueryParams() ?? [],
            'file'   => $files,
        ]);

        $serverParams = $request->getServerParams();

        $meta = [
            'ip'              => $serverParams['remote_addr'] ?? '0.0.0.0',
            'method'          => $request->getMethod(),
            'uri'             => $request->getUri()->getPath(),
            'content_length'  => $request->getHeaderLine('Content-Length'),
            'content_type'    => $request->getHeaderLine('Content-Type'),
            'origin'          => $request->getHeaderLine('Origin'),
            'host'            => $request->getHeaderLine('Host'),
            'accept'          => $request->getHeaderLine('Accept'),
            'x_forwarded_for' => $request->getHeaderLine('X-Forwarded-For'),
            'transfer_encoding' => $request->getHeaderLine('Transfer-Encoding'),
            // Session identity comes from the request, not from $data: the
            // merge above puts cookies first, so a same-named query/post field
            // would otherwise shadow the real cookie.
            'cookies'         => $cookies,
            'user_agent'      => $request->getHeaderLine('User-Agent'),
            // Keep these names in sync with identity.session.headers
            'headers'         => [
                'authorization' => $request->getHeaderLine('Authorization'),
                'x-token'       => $request->getHeaderLine('X-Token'),
                'x-auth-token'  => $request->getHeaderLine('X-Auth-Token'),
            ],
        ];

        $threats = SecurityGuard::guard($data, $meta);

        $securityHeaders = SecurityGuard::securityHeaders();

        $block = SecurityGuard::blockDecision($threats);
        if ($block !== null) {
            [$contentType, $body] = SecurityGuard::blockResponse($threats, $meta);
            $response = new \Hyperf\HttpMessage\Server\Response();
            // PSR-7: withHeader() is immutable, so reassign on each iteration
            $response = $response
                ->withStatus($block['status'])
                ->withHeader('Content-Type', $contentType)
                ->withBody(new \Hyperf\HttpMessage\Stream\SwooleStream($body));
            foreach ($securityHeaders as $name => $value) {
                $response = $response->withHeader($name, $value);
            }
            return $response;
        }

        $response = $handler->handle($request);
        foreach ($securityHeaders as $name => $value) {
            $response = $response->withHeader($name, $value);
        }
        return $response;
    }

    private function extractFiles(array $files): array
    {
        $out = [];
        foreach ($files as $key => $file) {
            if ($file instanceof \Hyperf\HttpMessage\Upload\UploadedFile) {
                $out[$key] = [
                    'name'     => $file->getClientFilename() ?? '',
                    'tmp_name' => $file->getStream()->getMetadata('uri') ?? '',
                ];
            } elseif (is_array($file)) {
                // PSR-7 keeps multi-file fields (photos[]) as nested arrays
                $out[$key] = $this->extractFiles($file);
            }
        }
        return $out;
    }
}
