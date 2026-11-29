<?php

declare(strict_types=1);

namespace App\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\ChoiceType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Validator\Constraints\NotBlank;

class BlockRuleFormType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('device_ip', TextType::class, [
                'label' => 'Docelowe Urządzenie (IP lub "any" = cała sieć)',
                'data' => '192.168.4.4',
                'attr' => [
                    'placeholder' => 'np. 192.168.4.4 (Smart TV) lub any',
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
                'constraints' => [new NotBlank()],
            ])
            ->add('domain', TextType::class, [
                'label' => 'Domena / URL / Endpoint API do zablokowania',
                'attr' => [
                    'placeholder' => 'np. acr0.samsungcloudsolution.com, log.byteoversea.com, tiktok.com',
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
                'constraints' => [new NotBlank()],
            ])
            ->add('category', ChoiceType::class, [
                'label' => 'Klasyfikacja zagrożenia (Anti-Spy / Anti-Tracker)',
                'choices' => [
                    '📺 Smart TV ACR / Samsung & LG Telemetry' => 'SAMSUNG_ACR',
                    '🇨🇳 China Telemetry / Spyware API (ByteDance/Xiaomi/Aliyun)' => 'CHINA_TELEMETRY',
                    '🎯 Global Adware & Web Tracker' => 'TRACKER',
                    '🔌 Zewnętrzny Endpoint REST API / GraphQL' => 'API',
                    '🌐 Strona WWW / Custom Block' => 'WWW',
                ],
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('submit', SubmitType::class, [
                'label' => '🚫 Zablokuj w Firewallu (NodeMCU ACL + Host)',
                'attr' => [
                    'class' => 'rounded-lg bg-rose-600 hover:bg-rose-500 px-4 py-2 text-xs font-bold text-white shadow cursor-pointer transition',
                ],
            ]);
    }
}
