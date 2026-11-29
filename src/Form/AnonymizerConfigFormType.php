<?php

declare(strict_types=1);

namespace App\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\CheckboxType;
use Symfony\Component\Form\Extension\Core\Type\ChoiceType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;

class AnonymizerConfigFormType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('target_os', ChoiceType::class, [
                'label' => 'System operacyjny hosta (Auto-instalator Tor + Privoxy + Playwright)',
                'choices' => [
                    '🐧 Linux (Debian / Ubuntu / Raspberry Pi OS / Arch)' => 'Linux',
                    '🍎 macOS (Apple Silicon / Intel Homebrew)' => 'Darwin',
                    '🪟 Windows 10 / 11 (Winget / Tor Expert Bundle)' => 'Windows',
                ],
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('rotation_strategy', ChoiceType::class, [
                'label' => 'Maskowanie nagłówków dla każdego połączenia (Headless Browser Fingerprint)',
                'choices' => [
                    '🤖 Perplexity AI + Playwright Headless Rotator (Dynamiczne UA dla każdego requestu)' => 'perplexity_playwright',
                    '🧅 Tor Browser 14.0 Strict Anti-Fingerprint (Firefox ESR)' => 'tor_firefox_esr',
                    '🎭 Playwright Stealth Chromium (macOS / Windows Residential)' => 'playwright_stealth',
                    '📱 iOS 18 Safari Private Relay Fingerprint' => 'ios_safari_private',
                ],
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('tor_socks_proxy', TextType::class, [
                'label' => 'Tor SOCKS5 Proxy Endpoint',
                'data' => 'socks5://127.0.0.1:9050',
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100 font-mono',
                ],
            ])
            ->add('privoxy_http_proxy', TextType::class, [
                'label' => 'Privoxy Free VPN HTTP Proxy Endpoint',
                'data' => 'http://127.0.0.1:8118',
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100 font-mono',
                ],
            ])
            ->add('block_samsung_acr', CheckboxType::class, [
                'label' => 'Automatyczna blokada telemetrii Smart TV (Samsung ACR, LG, Roku, Tizen Ads)',
                'required' => false,
                'data' => true,
            ])
            ->add('block_china_telemetry', CheckboxType::class, [
                'label' => 'Automatyczna blokada chińskich serwerów szpiegujących (ByteDance, Xiaomi, Aliyun IoT)',
                'required' => false,
                'data' => true,
            ])
            ->add('submit', SubmitType::class, [
                'label' => '🧅 Zapisz & Aktywuj Tarczę Anonimowości (Tor + Privoxy + Header Rotator)',
                'attr' => [
                    'class' => 'rounded-lg bg-purple-600 hover:bg-purple-500 px-4 py-2 text-xs font-bold text-white shadow cursor-pointer transition',
                ],
            ]);
    }
}
