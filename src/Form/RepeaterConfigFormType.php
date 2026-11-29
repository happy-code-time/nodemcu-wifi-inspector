<?php

declare(strict_types=1);

namespace App\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\ChoiceType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Validator\Constraints\NotBlank;

class RepeaterConfigFormType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('interface_mode', ChoiceType::class, [
                'label' => 'Źródło przechwytywania pakietów (Wireshark DPI & Firewall)',
                'choices' => [
                    '📡 NodeMCU v3.4 Repeater (/dev/ttyUSB0 + PCAP :8888) + Host (eth0 / wlan0)' => 'hybrid_all',
                    '🔌 Tylko płytka NodeMCU v3.4 Wi-Fi NAT Repeater' => 'nodemcu_only',
                    '💻 Tylko karta sieciowa hosta (eth0 / wlan0 Linux Socket)' => 'host_only',
                ],
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('ssid', TextType::class, [
                'label' => 'Domowa sieć Wi-Fi do wzmocnienia (Uplink SSID)',
                'attr' => [
                    'placeholder' => 'Wpisz lub wybierz ze skanera 2.4 GHz...',
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
                'constraints' => [new NotBlank()],
            ])
            ->add('password', PasswordType::class, [
                'label' => 'Hasło do domowej sieci Wi-Fi',
                'required' => false,
                'attr' => [
                    'placeholder' => '••••••••••••',
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('ap_ssid', TextType::class, [
                'label' => 'Nazwa nowej sieci Wi-Fi repeatera (AP SSID)',
                'data' => 'SecurityCenter_Repeater_EXT',
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
                'constraints' => [new NotBlank()],
            ])
            ->add('ap_password', PasswordType::class, [
                'label' => 'Hasło do sieci repeatera (min. 8 znaków)',
                'required' => false,
                'attr' => [
                    'placeholder' => '••••••••••••',
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('submit', SubmitType::class, [
                'label' => '💾 Zapisz w Pamięci Flash NodeMCU & Zastosuj Interfejsy',
                'attr' => [
                    'class' => 'rounded-lg bg-sky-500 hover:bg-sky-400 px-4 py-2 text-xs font-bold text-slate-950 shadow cursor-pointer transition',
                ],
            ]);
    }
}
