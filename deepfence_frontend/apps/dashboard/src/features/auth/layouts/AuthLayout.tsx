import { useMemo } from 'react';
import { Outlet } from 'react-router-dom';
import { cn } from 'tailwind-preset';
import { Card } from 'ui-components';

import AuthBg from '@/assets/auth-bg.svg';
import AuthBgLight from '@/assets/auth-bg-light.svg';
import { useTheme } from '@/theme/ThemeContext';

// BrandLogo — Kyro9 shield + K glyph (white-label brand mark).
const BrandLogo = () => {
  return (
    <svg
      width="40"
      height="40"
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
    >
      <defs>
        <linearGradient
          id="kyro9_brand_grad"
          x1="0"
          y1="0"
          x2="32"
          y2="32"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0.1" stopColor="#00C7F0" />
          <stop offset="1" stopColor="#0157FD" />
        </linearGradient>
      </defs>
      <path
        d="M16 2.5l11.5 4v7.6c0 7.2-4.8 12.8-11.5 15.9C9.3 26.9 4.5 21.3 4.5 14.1V6.5z"
        fill="none"
        stroke="url(#kyro9_brand_grad)"
        strokeWidth="2"
      />
      <path
        d="M11 11h2.4v3.3L16.6 11h2.9l-3.6 4 3.8 5h-3l-2.4-3.4-.9 1v2.4H11z"
        fill="url(#kyro9_brand_grad)"
      />
    </svg>
  );
};
export const AuthLayout = () => {
  const { mode } = useTheme();
  const bg = useMemo(() => {
    if (mode === 'light') {
      return AuthBgLight;
    }
    return AuthBg;
  }, [mode]);

  return (
    <div
      className="grid h-screen place-items-center overflow-auto"
      style={{
        background: `url("${bg}") no-repeat center center`,
        backgroundSize: 'cover',
        // backgroundColor: '#150C58',
      }}
    >
      <div className="relative">
        <div className="h-full grid place-items-center">
          <div className="flex mt-4">
            <BrandLogo />
            <span className="dark:text-text-input-value text-white text-h2 font-normal ml-2">
              Kyro9
            </span>
          </div>
          <Card className={cn('w-[360px] px-14 py-12 my-4 rounded-[15px] bg-bg-page')}>
            <Outlet />
          </Card>
        </div>
      </div>
    </div>
  );
};
